"""Projects among the inputs whose dependencies are not in the result: named, not passed over."""
import gzip
import json
import posixpath
import sqlite3
import time
from contextlib import closing

import pytest

from binwitness import cli
from binwitness.comparison import compare_results
from binwitness.uncovered import java
from helpers import make_image, make_jar, make_tar, make_zip
from test_not_read import folder_of_links, image_of_links, tar_of_links
from test_pypi import advisory, offline
from test_pypi import scanned as scanned_with


def pom(artifact, *dependencies, packaging="jar", parent=None, extra=""):
    """``dependencies``: "group:artifact", with "@" and a scope or "optional" after it."""
    stated = ""
    for dependency in dependencies:
        name, _, scope = dependency.partition("@")
        group, _, wanted = name.partition(":")
        stated += (f"<dependency><groupId>{group}</groupId><artifactId>{wanted}</artifactId><version>1.0</version>"
                   + ("<optional>true</optional>" if scope == "optional" else f"<scope>{scope}</scope>" if scope else "")
                   + "</dependency>")
    above = f"<parent><groupId>com.acme</groupId><artifactId>{parent}</artifactId><version>1</version></parent>" if parent else ""
    return (f"<project>{above}<groupId>com.acme</groupId><artifactId>{artifact}</artifactId><version>1</version>"
            f"<packaging>{packaging}</packaging>{extra}<dependencies>{stated}</dependencies></project>")


def packed(artifact, *libraries, group="com.acme"):
    """A jar a build put together, with libraries in it."""
    return make_jar(group, artifact, "1", {f"BOOT-INF/lib/{name}-1.0.jar": make_jar("org.lib", name, "1.0") for name in libraries})


def scanned(tmp_path, files, *args, more=()):
    app = tmp_path / "app"
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps(content) if isinstance(content, dict) else content
        (app / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    assert cli.main(offline(tmp_path, app, *more, "-o", str(tmp_path / "out"), *args)) == 0
    return json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))


def scanned_apart(tmp_path, given, files):
    """Each of ``given`` as an input of its own, out of a folder with all the files."""
    for name, content in files.items():
        (tmp_path / "all" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "all" / name).write_text(json.dumps(content) if isinstance(content, dict) else content)
    scan, _, *options = offline(tmp_path, tmp_path, "-o", str(tmp_path / "out"))
    assert cli.main([scan, *(str(tmp_path / "all" / name) for name in given), *options]) == 0
    return json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))


def left_out(result):
    return {kind: [at.removeprefix("app/") for at in places] for kind, places in result["not_covered"].items()}


def taken_for_covered(result):
    return {kind: [at.removeprefix("app/") for at in places] for kind, places in result["taken_for_covered"].items()}


LOCK = {"name": "web", "lockfileVersion": 3, "packages": {"": {"dependencies": {"axios": "1.0.0"}},
                                                          "node_modules/axios": {"version": "1.0.0"}}}
WEB = {"name": "web", "dependencies": {"axios": "^1.0.0"}}


def test_what_a_project_that_is_not_covered_asks_for_is_in_the_result(tmp_path):
    result = scanned(tmp_path, {
        "web/package.json": {"name": "web", "dependencies": {"axios": "^1.0.0", "ours": "1.0.0", "b": "./b"}, "devDependencies": {"vite": "5"}},
        "ours/package.json": {"name": "ours"}, "bad/package.json": "{",
        "job/pyproject.toml": '[project]\nname = "job"\ndependencies = ["Delta_x==1.0", "tool>=2"]\n'
                              '[project.optional-dependencies]\nfast = ["orjson", "tool<4"]\n[dependency-groups]\ndev = ["pytest"]\n',
        "old/setup.py": "from setuptools import setup\nsetup(name='old', install_requires=read())\n",
        "lib/setup.py": "from setuptools import setup\nmore = {'s': ['pysocks>=1']}\n"
                        "setup(name='lib', install_requires=['idna<4', 'job'], extras_require=more)\n",
        "cfg/setup.cfg": "[options]\ninstall_requires =\n  attrs>=20\n[options.extras_require]\nx =\n  six\n",
        "api/pom.xml": pom("api", "org.lib:log", "org.lib:unit@test", "com.acme:core"), "core/pom.xml": pom("core"),
        "boot/pom.xml": pom("boot", "org.lib:log", "org.springframework.boot:spring-boot-starter-web"),
        "svc/build.gradle": "dependencies {\nimplementation 'org.lib:log:1.0'\nimplementation libs.jackson\n}", "src/go.mod": "module x\n",
        "full/package.json": WEB, "full/package-lock.json": LOCK})
    assert result["not_covered_asks"] == {
        "npm": {"app/web/package.json": {"axios": "^1.0.0", "vite": "5"}, "app/bad/package.json": {"*": None}},
        "Python": {"app/job/pyproject.toml": {"delta-x": "==1.0", "tool": ">=2 || <4", "orjson": "*", "pytest": "*"},
                   "app/old/setup.py": {"*": None}, "app/lib/setup.py": {"idna": "<4", "pysocks": ">=1"},
                   "app/cfg/setup.cfg": {"attrs": ">=20", "six": "*"}},
        # The names are the artifactIds. What a starter brings, or an alias stands for, is not in the build file.
        "Java": {"app/api/pom.xml": {"log": None}, "app/boot/pom.xml": {"*": None, "log": None, "spring-boot-starter-web": None},
                 "app/svc/build.gradle": {"*": None, "log": None}}}


# ---- Java ----

def test_a_back_end_that_was_not_built_is_named_though_the_front_end_was_read(tmp_path, capsys):
    result = scanned(tmp_path, {"api/pom.xml": pom("api", "org.lib:log"), "web/package.json": WEB, "web/package-lock.json": LOCK})
    assert left_out(result) == {"Java": ["api/pom.xml"]}
    assert any("app/api/pom.xml" in w and "mvn package" in w and "not in this result" in w for w in result["warnings"])
    line, = [line for line in capsys.readouterr().out.splitlines() if line.startswith("NOT COVERED")]
    assert "Java" in line and "app/api/pom.xml" in line


@pytest.mark.parametrize("jar", ["api/target/renamed.jar", "deploy/renamed.jar"])
def test_a_jar_built_from_a_pom_speaks_for_it(tmp_path, jar):
    assert left_out(scanned(tmp_path, {"api/pom.xml": pom("api", "org.lib:log"), jar: packed("api", "log")})) == {}


def test_a_war_built_from_a_pom_speaks_for_it(tmp_path):
    war = make_zip({"WEB-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")})
    for n, place in enumerate(("shop/target/ROOT.war", "deploy/shop-1.0.war", "deploy/ROOT.war")):
        assert left_out(scanned(tmp_path / str(n), {"shop/pom.xml": pom("shop", "org.lib:log", packaging="war"), place: war})) == {}


def test_each_service_of_a_repository_is_asked_for_its_own_jar(tmp_path):
    files = {"pom.xml": pom("all", packaging="pom", extra="<modules><module>a</module><module>b</module></modules>"),
             "a/pom.xml": pom("a", "org.lib:log", "org.lib:web", parent="all"), "a/target/a.jar": packed("a", "log", "web"),
             # All it requires is in the other's jar too, in the versions of the other.
             "b/pom.xml": pom("b", "org.lib:log", parent="all")}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["b/pom.xml"]}


STARTERS = [f"org.springframework.boot:spring-boot-starter-{name}" for name in ("web", "actuator", "security")]


@pytest.mark.parametrize("asks", [STARTERS, [*STARTERS, "org.lib:log"]])
@pytest.mark.parametrize("build, place", [("pom.xml", "api/target/api-1.jar"), ("pom.xml", "deploy/renamed.jar"),
                                          ("build.gradle", "api/build/libs/api.jar")])
def test_starters_are_asked_for_and_not_looked_for(tmp_path, asks, build, place):
    # Spring Boot's plugins leave its starters, which are empty, out of the jar they make.
    text = pom("api", *asks) if build == "pom.xml" else "dependencies { %s }" % "\n".join(f"implementation '{name}'" for name in asks)
    files = {f"api/{build}": text}
    assert left_out(scanned(tmp_path, files)) == {"Java": [f"api/{build}"]}
    assert left_out(scanned(tmp_path / "thin", {**files, place: make_jar("com.acme", "api", "1")})) == {"Java": [f"api/{build}"]}
    assert left_out(scanned(tmp_path / "2", {**files, place: packed("api", "spring-boot", "log", "web")})) == {}


@pytest.mark.parametrize("asks", [STARTERS, [*STARTERS, "org.lib:log", "org.lib:json"]])
@pytest.mark.parametrize("build", ["pom.xml", "build.gradle"])
@pytest.mark.parametrize("place", ["api/target/lib/{}", "deploy/lib/{}", "api/lib/{}", "deploy/all.zip"])
def test_a_library_that_is_not_spring_boot_s_is_not_what_a_starter_brings_in(tmp_path, asks, build, place):
    text = pom("api", *asks) if build == "pom.xml" else "dependencies { %s }" % "\n".join(f"implementation '{name}'" for name in asks)

    def told(name, *libraries):
        jars = {f"{library}-1.0.jar": make_jar("org.other", library, "1.0") for library in libraries}
        own = make_jar("com.acme", "api", "1")
        there = {place: make_zip({"api-1.jar": own, **jars})} if place.endswith(".zip") else {
            posixpath.dirname(posixpath.dirname(place)) + "/api-1.jar": own, **{place.format(jar): data for jar, data in jars.items()}}
        return left_out(scanned(tmp_path / name, {f"api/{build}": text, **there}))
    assert told("others", "foo", "bar", "baz") == {"Java": [f"api/{build}"]}
    assert told("all", "spring-boot", "spring-web", "log", "json") == {}


def test_the_libraries_of_starters_copied_beside_the_project_are_its_own(tmp_path):
    # mvn dependency:copy-dependencies, without a build.
    lib = {f"api/lib/{name}-1.0.jar": make_jar("org.lib", name, "1.0") for name in ("spring-boot", "spring-web", "log")}
    assert left_out(scanned(tmp_path, {"api/pom.xml": pom("api", *STARTERS), **lib})) == {}
    # Those of another place may be another's.
    beside = {at.replace("api/", "web/"): data for at, data in lib.items()}
    assert left_out(scanned(tmp_path / "2", {"api/pom.xml": pom("api", *STARTERS), **beside})) == {"Java": ["api/pom.xml"]}


def test_the_jars_of_the_modules_are_not_what_they_ask_for(tmp_path):
    files = {"api/build.gradle": "dependencies { implementation(libs.log)\n implementation(libs.web) }",
             "job/build.gradle": "dependencies { implementation(libs.log)\n implementation(libs.web) }"}
    thin = {"api-1.0.jar": make_jar(), "job-1.0.jar": make_jar()}
    assert left_out(scanned(tmp_path, files | {"all.zip": make_zip(thin)})) == {"Java": ["api/build.gradle", "job/build.gradle"]}
    whole = thin | {f"{name}-1.0.jar": make_jar("org.lib", name, "1.0") for name in ("log", "web")}
    assert left_out(scanned(tmp_path / "2", files | {"all.zip": make_zip(whole)})) == {}


def test_a_module_that_another_one_packs_is_covered(tmp_path):
    whole = make_jar("com.acme", "app", "1", {"BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"),
                                              "BOOT-INF/lib/common-1.jar": make_jar("com.acme", "common", "1")})
    files = {"common/pom.xml": pom("common", "org.lib:log"), "app/pom.xml": pom("app", "com.acme:common"), "app.jar": whole}
    assert left_out(scanned(tmp_path, files)) == {}


def test_what_a_covered_build_uses_is_covered_under_any_file_name(tmp_path):
    whole = make_zip({"META-INF/MANIFEST.MF": "", "BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"),
                      "BOOT-INF/lib/acme-core-1.jar": make_jar()})
    files = {"core/build.gradle": "dependencies { api 'org.lib:log:1.0'\n api 'org.lib:never-packed:1.0'\n api 'org.lib:nor-this:1.0' }",
             "job/build.gradle": "dependencies { implementation project(':core')\n implementation 'org.lib:log:1.0' }"}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["core/build.gradle", "job/build.gradle"]}
    assert left_out(scanned(tmp_path, {"job/build/libs/job.jar": whole})) == {}


def test_a_scope_the_parent_manages_is_the_modules(tmp_path):
    managed = ("<dependencyManagement><dependencies><dependency><groupId>org.lib</groupId><artifactId>junit</artifactId>"
               "<version>1</version><scope>test</scope></dependency></dependencies></dependencyManagement>")
    files = {"pom.xml": pom("parent", packaging="pom", extra=managed), "api/pom.xml": pom("api", "org.lib:junit", parent="parent")}
    assert left_out(scanned(tmp_path, files)) == {}


def test_a_folder_with_two_build_files_is_named_once(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log"), "api/build.gradle": "dependencies { api 'org.lib:log:1.0' }"}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["api/pom.xml"]}


def test_a_build_kept_in_the_archive_it_came_in(tmp_path):
    source = {"repo/api/pom.xml": pom("api", "org.lib:log"), "repo/web/package.json": json.dumps(WEB)}
    assert left_out(scanned(tmp_path, {"all.zip": make_zip(source)})) == {
        "Java": ["all.zip!/repo/api/pom.xml"], "npm": ["all.zip!/repo/web/package.json"]}
    built = {**source, "repo/api/target/api.jar": packed("api", "log"), "repo/web/yarn.lock":
             'axios@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/axios/-/axios-1.0.0.tgz#abc"\n'}
    assert left_out(scanned(tmp_path, {"all.zip": make_zip(built)})) == {}


def test_a_build_speaks_for_a_project_with_half_of_what_it_asks_for_and_one_that_may_be_any_with_nearly_all(tmp_path):
    war = {f"WEB-INF/lib/l{n}-1.0.jar": make_jar("org.lib", f"l{n}", "1.0") for n in range(5)}
    for n, (count, place, named) in enumerate([
            (10, "deploy/shop-1.0.war", False), (11, "deploy/shop-1.0.war", True), (11, "shop/target/x.war", True),
            (6, "deploy/ROOT.war", False), (7, "deploy/ROOT.war", True)]):
        files = {"shop/pom.xml": pom("shop", *(f"org.lib:l{k}" for k in range(count)), packaging="war"), place: make_zip(war)}
        assert left_out(scanned(tmp_path / str(n), files)) == ({"Java": ["shop/pom.xml"]} if named else {}), (count, place)


def test_a_build_that_only_has_what_a_project_asks_for_is_said_to_be_taken_for_its_own(tmp_path):
    libraries = {name: make_jar("org.lib", name, "1.0") for name in ("log", "web")}
    war = make_zip({f"WEB-INF/lib/{name}-1.0.jar": jar for name, jar in libraries.items()})
    api = {"api/pom.xml": pom("api", "org.lib:log")}
    for n, (files, taken) in enumerate([
            ({"lib/log-1.0.jar": libraries["log"]}, True), ({"deploy/ROOT.war": war}, True),
            # Its own by its folder, its coordinates or its name, and what one that is used by such a project is in.
            ({"api/lib/log-1.0.jar": libraries["log"]}, False),
            ({"api/target/x.jar": packed("api", "log")}, False), ({"deploy/x.jar": packed("api", "log")}, False), ({"deploy/api-1.0.war": war}, False),
            ({"app/pom.xml": pom("app", "com.acme:api"), "app/target/app.jar": packed("app", "log", "api")}, False),
            ({"app/pom.xml": pom("app", "com.acme:api", "org.lib:web"), "deploy/ROOT.war": war}, True)]):
        result = scanned(tmp_path / str(n), {**api, **files})
        assert left_out(result) == {}
        assert ("api/pom.xml" in taken_for_covered(result).get("Java", [])) is taken, files.keys()
        assert result["covered_from_elsewhere"].get("Java", []) == result["taken_for_covered"].get("Java", [])


def test_what_is_called_after_spring_boot_is_not_what_a_starter_brings_in(tmp_path):
    """Nor is a project's own jar, or that of a module beside it, whatever it is called."""
    web = STARTERS[0]
    brought = {f"{name}-3.2.0.jar": make_jar("org.springframework.boot", name, "3.2.0") for name in ("spring-boot", "spring-boot-autoconfigure")}
    for n, own in enumerate(("spring-boot-demo", "spring-boot")):
        for at in ("target", "deploy"):
            alone = {"pom.xml": pom(own, web), f"{at}/{own}-1.jar": make_jar("com.acme", own, "1")}
            assert left_out(scanned(tmp_path / f"{n}{at}", alone)) == {"Java": ["pom.xml"]}, (own, at)
            beside = {f"{at}/lib/{name}": data for name, data in brought.items()}
            assert left_out(scanned(tmp_path / f"{n}{at}lib", alone | beside)) == {}, (own, at)
        sibling = {"pom.xml": pom("all", packaging="pom", extra=f"<modules><module>orders</module><module>{own}</module></modules>"),
                   "orders/pom.xml": pom("orders", web, parent="all"), f"{own}/pom.xml": pom(own, parent="all"),
                   "dist/orders-1.jar": make_jar("com.acme", "orders", "1"), f"dist/{own}-1.jar": make_jar("com.acme", own, "1")}
        assert left_out(scanned(tmp_path / f"{n}sibling", sibling)) == {"Java": ["orders/pom.xml"]}, own
        assert left_out(scanned(tmp_path / f"{n}both", sibling | {f"dist/{name}": data for name, data in brought.items()})) == {}, own


CATALOG = "dependencies {\nimplementation(libs.web)\nimplementation(libs.orm)\nimplementation('org.lib:log:1.0')\n}"


@pytest.mark.parametrize("build, there, named, taken", [
    # A tool's copy of the one library that the file states a version of.
    ({"api/pom.xml": pom("api", *STARTERS, "org.lib:log")}, ["tools/lib/log"], True, False),
    ({"api/pom.xml": pom("api", *STARTERS, "org.lib:log")}, ["api/lib/log"], True, False),
    ({"api/pom.xml": pom("api", *STARTERS, "org.lib:log")}, ["dist/lib/log", "dist/lib/spring-boot"], False, True),
    ({"api/pom.xml": pom("api", *STARTERS, "org.lib:log")}, ["api/lib/log", "api/lib/spring-boot"], False, False),
    ({"api/pom.xml": pom("api", *STARTERS, *(f"org.lib:l{n}" for n in range(20)))}, [f"dist/lib/l{n}" for n in range(20)], False, True),
    ({"api/build.gradle": CATALOG}, ["tools/lib/log"], True, False), ({"api/build.gradle": CATALOG}, ["api/lib/log"], True, False),
    # In its own folder, what it has no name for can be any of the rest.
    ({"api/build.gradle": CATALOG}, ["api/lib/log", "api/lib/web-x", "api/lib/orm-x"], False, False)])
def test_a_project_that_asks_for_more_than_it_names_is_not_covered_by_the_little_that_it_names(tmp_path, build, there, named, taken):
    result = scanned(tmp_path, build | {f"{at}-1.0.jar": make_jar("org.lib", at.rpartition("/")[2], "1.0") for at in there})
    assert left_out(result) == ({"Java": [*build]} if named else {})
    assert taken_for_covered(result) == ({"Java": [*build]} if taken else {})


def test_libraries_in_the_folder_of_a_project_in_other_versions_than_it_states_need_not_be_its_own(tmp_path):
    """Its build has the version that its pom.xml states, unlike an application of another's that lies below."""
    api = {"api/pom.xml": pom("api", "org.lib:log", packaging="war")}
    for n, (at, taken) in enumerate([("api/admin/app.war", True), ("api/target/x.war", False), ("api/admin/api.war", False)]):
        result = scanned(tmp_path / str(n), {**api, at: make_zip({"WEB-INF/lib/log-2.0.jar": make_jar("org.lib", "log", "2.0")})})
        assert (left_out(result), taken_for_covered(result)) == ({}, {"Java": ["api/pom.xml"]} if taken else {}), at
        assert [*result["not_covered_asks"].get("Java", {}).values()] == ([{"log": None}] if taken else [])


PARENT = ("<project><groupId>com.acme</groupId><artifactId>all</artifactId><version>1</version><packaging>pom</packaging>"
          "<properties><log.version>{}</log.version></properties><dependencyManagement><dependencies><dependency><groupId>org.lib</groupId>"
          "<artifactId>log</artifactId><version>${{log.version}}</version></dependency></dependencies></dependencyManagement></project>")


def asks_for_log(version, extra="", parent=None):
    stated = f"<version>{version}</version>" if version else ""
    return pom("api", "org.lib:log", parent=parent, extra=extra).replace("<version>1.0</version>", stated)


@pytest.mark.parametrize("files, named", [
    ({"api/pom.xml": asks_for_log("1.0")}, False), ({"api/pom.xml": asks_for_log("2.0")}, True), ({"api/pom.xml": asks_for_log(None)}, False),
    ({"api/pom.xml": asks_for_log("[1.0,3.0)")}, False), ({"api/pom.xml": asks_for_log("${revision}")}, False),
    ({"api/pom.xml": asks_for_log("[2.0,3.0)")}, True), ({"api/pom.xml": asks_for_log("${v}", "<properties><v>(,0.9],[2,)</v></properties>")}, True),
    ({"api/pom.xml": asks_for_log("${v}", "<properties><v>1.0</v></properties>")}, False),
    ({"api/pom.xml": asks_for_log("${v}", "<properties><v>2.0</v></properties>")}, True),
    # By the parent that it has among the inputs, whose properties it can set.
    ({"pom.xml": PARENT.format("1.0"), "api/pom.xml": asks_for_log(None, parent="all")}, False),
    ({"pom.xml": PARENT.format("2.0"), "api/pom.xml": asks_for_log(None, parent="all")}, True),
    ({"pom.xml": PARENT.format("1.0"), "api/pom.xml": asks_for_log(None, "<properties><log.version>2.0</log.version></properties>", "all")}, True),
    ({"pom.xml": PARENT.format("2.0"), "api/pom.xml": asks_for_log("1.0", parent="all")}, False),
    *(({"api/build.gradle": f"dependencies {{ implementation {stated} }}"}, named) for stated, named in (
        ("'org.lib:log:1.0'", False), ("'org.lib:log:2.0'", True), ("'org.lib:log'", False), ('"org.lib:log:$v"', False),
        ("'org.lib:log:1.+'", False), ("'org.lib:log:2.+'", True), ("'org.lib:log:+'", False), ("'org.lib:log:2.0@aar'", True),
        ("'org.lib:log:[2.0, 3.0[!!2.1'", True), ("'org.lib:log:1.0!!'", False), ("'org.lib:log:2.0!!'", True), ("'org.lib:log:1.0:all'", False),
        ("group: 'org.lib', name: 'log', version: '2.0'", True), ("group: 'org.lib', name: 'log', version: '1.0'", False),
        ("group: 'org.lib', name: 'log', version: v", False), ("'org.lib', 'log', '2.0'", True))),
    ({"api/build.sbt": 'libraryDependencies += "org.lib" % "log" % "1.0"'}, False),
    ({"api/build.sbt": 'libraryDependencies += "org.lib" % "log" % "2.0" % "compile"'}, True),
    *(({"api/ivy.xml": f'<ivy-module><dependencies><dependency org="org.lib" name="log" rev="{rev}"/></dependencies></ivy-module>'}, named) for rev, named in (
        ("1.0", False), ("2.0", True), ("latest.release", False), ("[1.0,3.0)", False), ("[2.0,3.0[", True), ("${log}", False))),
    # In a variable of the script's, of one above it or of a gradle.properties, the nearest first.
    *((files | {"api/build.gradle": files.get("api/build.gradle", "") + "\ndependencies { implementation " + stated + " }"}, named) for files, stated, named in (
        ({"api/build.gradle": "def logVersion = '1.0'"}, '"org.lib:log:$logVersion"', False),
        ({"api/build.gradle": "def logVersion = '2.0'"}, '"org.lib:log:$logVersion"', True),
        ({"api/build.gradle": "ext { logVersion = '2.0' }"}, '"org.lib:log:${logVersion}"', True),
        ({"api/build.gradle": "ext.logVersion = '2.0'"}, "'org.lib:log:' + logVersion", True),
        ({"api/build.gradle": "ext.versions = [web: '1.0', log: '2.0']"}, '"org.lib:log:${versions.log}"', True),
        ({"api/build.gradle": "ext.versions = [web: '2.0', log: '1.0']"}, '"org.lib:log:$versions.log"', False),
        ({"api/build.gradle": "ext { set('logVersion', '2.0') }"}, '"org.lib:log:${property(\'logVersion\')}"', True),
        ({"api/build.gradle": 'val logVersion: String by extra("2.0")'}, '("org.lib:log:$logVersion")', True),
        ({"api/build.gradle": 'extra["log.version"] = "2.0"'}, '("org.lib:log:${extra["log.version"]}")', True),
        ({"build.gradle": "ext { logVersion = '2.0' }"}, "group: 'org.lib', name: 'log', version: rootProject.ext.logVersion", True),
        ({"build.gradle": "ext { logVersion = '2.0' }", "api/build.gradle": "ext.logVersion = '1.0'"}, '"org.lib:log:$logVersion"', False),
        ({"gradle.properties": "# 1.0\norg.gradle.jvmargs=-Xmx2g\nlogVersion=2.0\n"}, '"org.lib:log:$logVersion"', True),
        ({"api/gradle.properties": "logVersion : 1.0\n", "gradle.properties": "logVersion=2.0\n"}, '"org.lib:log:${project.logVersion}"', False),
        ({"apart/gradle.properties": "logVersion=2.0\n"}, '"org.lib:log:$logVersion"', False),
        # Which of the two holds is not known.
        ({"api/build.gradle": "def logVersion = '2.0'\nif (old) { logVersion = '1.5' }"}, '"org.lib:log:$logVersion"', False),
        # What a constraint says of it.
        ({"api/build.gradle": "dependencies { constraints { implementation 'org.lib:log:2.0' } }"}, "'org.lib:log'", True),
        ({"api/build.gradle": "dependencies { constraints { implementation('org.lib:log:1.0') { because 'x' } } }"}, "'org.lib:log'", False)))])
def test_a_library_in_a_version_that_is_not_asked_for_does_not_cover_a_java_project(tmp_path, files, named):
    """Unless its own build put it there, or nothing tells the one or the other version."""
    log = make_jar("org.lib", "log", "1.0")
    for n, (place, jar, tells) in enumerate([
            ("lib/log-1.0.jar", log, True), ("lib/x.jar", log, True), ("lib/log-1.0.jar", make_jar(), True), ("lib/log-1.0-all.jar", make_jar(), True),
            ("lib/log.jar", make_jar(), False), ("deploy/any.war", make_zip({"WEB-INF/lib/log-1.0.jar": log}), True),
            ("deploy/any.jar", shaded(None, "log", group=None), True), ("api/lib/log-1.0.jar", log, False),
            ("api/target/api.jar" if "api/pom.xml" in files else "api/build/libs/api.jar", packed("api", "log"), False)]):
        result = scanned(tmp_path / str(n), {**files, place: jar})
        at = next(at for at in files if at.startswith("api/"))
        assert left_out(result) == ({"Java": [at]} if named and tells else {}), place


def test_the_version_of_scala_in_a_file_name_is_not_that_of_the_library(tmp_path):
    script = {"api/build.sbt": 'libraryDependencies += "org.lib" %% "log" % "1.0"'}
    for n, (name, named) in enumerate([("log_2.13-1.0", False), ("log_3-1.0", False), ("log_2.13-2.0", True)]):
        assert left_out(scanned(tmp_path / str(n), {**script, f"lib/{name}.jar": make_jar()})) == (
            {"Java": ["api/build.sbt"]} if named else {}), name


def test_a_snapshot_is_known_by_the_version_it_is_of(tmp_path):
    files = {"api/pom.xml": asks_for_log("1.0-SNAPSHOT"), "lib/log-1.0-20240102.030405-6.jar": make_jar()}
    assert left_out(scanned(tmp_path, files)) == {}


def test_what_is_not_there_of_what_a_project_taken_for_covered_asks_for_is_in_the_result(tmp_path):
    files = {"api/pom.xml": pom("api", *(f"org.lib:l{n}" for n in range(11))).replace("l0</artifactId><version>1.0", "l0</artifactId><version>2.0"),
             "deploy/any.war": make_zip({f"WEB-INF/lib/l{n}-1.0.jar": make_jar("org.lib", f"l{n}", "1.0") for n in range(10)})}
    result = scanned(tmp_path, files)
    assert (left_out(result), taken_for_covered(result)) == ({}, {"Java": ["api/pom.xml"]})
    assert result["not_covered_asks"] == {"Java": {"app/api/pom.xml": {"l0": None, "l10": None}}}


def test_what_is_another_projects_does_not_speak_for_it(tmp_path):
    ours, theirs = {"b/pom.xml": pom("b", "org.lib:log")}, {"a/pom.xml": pom("a", "org.lib:log")}
    log = make_jar("org.lib", "log", "1.0")
    for n, files in enumerate([
            {**theirs, "deploy/a-1.0.war": make_zip({"WEB-INF/lib/log-1.0.jar": log})},     # by its name
            {**theirs, "a/target/lib/log-1.0.jar": log},                                    # by its folder
            {**theirs, "a/target/any.jar": shaded(None, "log", "web", group=None)},
            {"b-1.jar": packed("b", "log", group="org.other")}]):                           # by its groupId
        assert left_out(scanned(tmp_path / str(n), {**ours, **files})) == {"Java": ["b/pom.xml"]}


def test_what_the_modules_of_a_module_use_is_covered_with_it(tmp_path):
    script = "dependencies { implementation project(':%s')\n implementation 'org.lib:%s:1.0' }"
    files = {"job/build.gradle": script % ("core", "log"), "core/build.gradle": script % ("base", "web"),
             "base/build.gradle": "dependencies { implementation 'org.lib:deep:1.0' }", "job/build/libs/job.jar": packed("x", "log")}
    assert left_out(scanned(tmp_path, files)) == {}


@pytest.mark.parametrize("place", ["all/target/all-exec.jar", "deploy/all-1.0-exec.jar"])
@pytest.mark.parametrize("core", [make_jar("com.acme", "core", "1"), make_jar()])
def test_a_module_that_only_puts_the_others_together_speaks_for_them(tmp_path, place, core):
    files = {"core/pom.xml": pom("core", "org.lib:log", "org.lib:a", "org.lib:b"), "all/pom.xml": pom("all", "com.acme:core"),
             "core/target/core-1.jar": core,
             place: make_zip({"META-INF/MANIFEST.MF": "", "BOOT-INF/lib/core-1.jar": core,
                              "BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")})}
    assert left_out(scanned(tmp_path, files)) == {}


def test_a_jar_under_another_name_is_known_by_its_coordinates(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log", "org.lib:web"), "deploy/renamed.jar": packed("api", "log")}
    assert left_out(scanned(tmp_path, files)) == {}


def war(*libraries, artifact=None, folder=""):
    """A web application that Maven put together, or its files."""
    stated = {f"META-INF/maven/com.acme/{artifact}/pom.properties": f"groupId=com.acme\nartifactId={artifact}\nversion=1\n"} if artifact else {}
    files = {**stated, **{f"WEB-INF/lib/{name}-1.0.jar": make_jar("org.lib", name, "1.0") for name in libraries}}
    return {folder + name: content for name, content in files.items()} if folder else make_zip(files)


@pytest.mark.parametrize("deployed", [
    lambda artifact, *libraries: {"deploy/ROOT.war": war(*libraries, artifact=artifact)},
    lambda artifact, *libraries: {"deploy/all.zip": make_zip({"webapps/ROOT.war": war(*libraries, artifact=artifact)})},
    lambda artifact, *libraries: war(*libraries, artifact=artifact, folder="tomcat/webapps/ROOT/")])
def test_a_web_application_under_another_name_is_known_by_its_coordinates(tmp_path, deployed):
    files = {"shop/pom.xml": pom("shop", "org.lib:log", "org.lib:web", packaging="war"),
             "other/pom.xml": pom("other", "org.lib:log", packaging="war")}
    result = scanned(tmp_path / "1", {**files, **deployed("shop", "log")})
    assert (left_out(result), taken_for_covered(result)) == ({"Java": ["other/pom.xml"]}, {})
    # Without coordinates it may be anybody's.
    result = scanned(tmp_path / "2", {**files, **deployed(None, "log")})
    assert (left_out(result), taken_for_covered(result)) == ({"Java": ["shop/pom.xml"]}, {"Java": ["other/pom.xml"]})


def test_a_module_is_told_from_another_of_its_name(tmp_path):
    """By its groupId, by the project that uses it and by where what was built is."""
    def of(group, text):
        return text.replace("com.acme", group)
    maven = {"a/common/pom.xml": of("com.a", pom("common", "org.lib:log")),
             "a/web/pom.xml": of("com.a", pom("web", "com.acme:common", "org.lib:log", packaging="war")),
             "a/web/target/web-1.war": make_zip({"WEB-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"),
                                                 "WEB-INF/lib/common-1.jar": make_jar("com.a", "common", "1")})}
    assert left_out(scanned(tmp_path / "1", {**maven, "b/common/pom.xml": of("com.b", pom("common", "org.lib:deep"))})) == {
        "Java": ["b/common/pom.xml"]}
    script = "dependencies { implementation 'org.lib:log:1.0'\n implementation 'org.lib:deep:1.0' }"
    assert left_out(scanned(tmp_path / "2", {**maven, "b/common/build.gradle": script})) == {"Java": ["b/common/build.gradle"]}
    # The copy of a repository beside it.
    copied = {f"old/{name}": text for name, text in maven.items() if name.endswith("pom.xml")}
    assert left_out(scanned(tmp_path / "3", {**maven, **copied})) == {"Java": ["old/a/common/pom.xml", "old/a/web/pom.xml"]}
    gradle = {"a/app/build.gradle": "dependencies { implementation project(':x:common')\n implementation 'org.lib:log:1.0' }",
              "a/app/build/libs/app.jar": packed("x", "log"),
              **{f"{place}/common/build.gradle": "dependencies { implementation 'org.lib:deep:1.0' }" for place in ("a/x", "a/y", "b/x")}}
    assert left_out(scanned(tmp_path / "4", gradle)) == {"Java": ["a/y/common/build.gradle", "b/x/common/build.gradle"]}


def test_a_file_named_as_two_modules_are_is_taken_for_that_of_either(tmp_path):
    files = {f"{place}/api/pom.xml": pom("api", *asks).replace("com.acme", place)
             for place, asks in (("a", ["org.lib:log"]), ("b", ["org.lib:log", "org.lib:deep"]))}
    result = scanned(tmp_path, {**files, "deploy/api.war": war("log")})
    assert (left_out(result), taken_for_covered(result)) == ({"Java": ["b/api/pom.xml"]}, {"Java": ["a/api/pom.xml"]})


@pytest.mark.parametrize("path", ["project(':shared-core')", 'project(path: ":shared-core")', "projects.sharedCore"])
def test_a_gradle_module_is_used_by_its_path_or_its_accessor(tmp_path, path):
    files = {"app/build.gradle": f"dependencies {{ implementation({path})\n implementation 'org.lib:log:1.0' }}",
             "app/build/libs/app.jar": packed("x", "log"), "shared-core/build.gradle": "dependencies { api 'org.lib:deep:1.0' }"}
    assert left_out(scanned(tmp_path, files)) == {}


@pytest.mark.parametrize("ending", [".tar.gz", ".tgz", "-1.0.tar", ".zip"])
def test_a_distribution_is_its_projects_by_its_name(tmp_path, ending):
    files = {f"shop/lib/{name}-1.0.jar": make_jar("org.lib", name, "1.0") for name in ("log", "web")}
    whole = make_zip(files) if ending == ".zip" else make_tar(files) if ending.endswith("tar") else gzip.compress(make_tar(files))
    result = scanned(tmp_path, {"src/shop/pom.xml": pom("shop", "org.lib:log", "org.lib:web"), f"dist/shop{ending}": whole})
    assert (left_out(result), taken_for_covered(result)) == ({}, {})


def test_nothing_is_in_the_folder_of_a_build_file_that_is_an_input_by_itself():
    jar = ["any.war!/WEB-INF/lib/log-1.0.jar"], ("org.lib", "log", "1.0"), []
    assert java({"pom.xml": pom("shop", "org.lib:log").encode()}, [jar]) == ({}, {"pom.xml": set()})


def shaded(artifact, *libraries, group="com.acme"):
    """A jar with the classes of its libraries unpacked into it."""
    return make_jar(group, artifact, "1", {f"META-INF/maven/org.lib/{name}/pom.properties":
                                           f"groupId=org.lib\nartifactId={name}\nversion=1.0\n" for name in libraries})


@pytest.mark.parametrize("place, jar, named", [
    # Its own by its coordinates, in the folder another module puts everything together in.
    ("dist/target/all.zip", make_zip({"lib/core-1.jar": make_jar("com.acme", "core", "1"),
                                      "lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")}), False),
    ("dist/target/core-1.jar", shaded("core", "log"), False),
    # By a name that another module's could have as well.
    ("dist/target/core-1.jar", make_jar(None, None, None, {"BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")}), True),
    # Beside its libraries in an archive of any name.
    ("deploy/ROOT.war", make_zip({"WEB-INF/lib/core-1.jar": make_jar("com.acme", "core", "1"),
                                  "WEB-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")}), False),
    # Nobody's by its name, with all that is asked for unpacked into it.
    ("deploy/any.jar", make_jar(None, None, None, {f"META-INF/maven/org.lib/{name}/pom.properties":
        f"groupId=org.lib\nartifactId={name}\nversion=1.0\n" for name in ("log", "web")}), False),
    # Another module's, with all that is asked for unpacked into it.
    ("deploy/dist-1.jar", shaded("dist", "log", "web"), True)])
def test_whose_a_jar_is(tmp_path, place, jar, named):
    files = {"core/pom.xml": pom("core", "org.lib:log", "org.lib:web"), "dist/pom.xml": pom("dist"), place: jar}
    assert left_out(scanned(tmp_path, files)) == ({"Java": ["core/pom.xml"]} if named else {})


def test_the_build_of_a_module_does_not_speak_for_another_of_its_name(tmp_path):
    script = "dependencies { implementation 'org.lib:log:1.0' }"
    whole = make_zip({"META-INF/MANIFEST.MF": "", "BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")})
    files = {"orders/api/build.gradle": script, "billing/api/build.gradle": script, "billing/api/build/libs/api.jar": whole}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["orders/api/build.gradle"]}


@pytest.mark.parametrize("beside", ["app/tools/log-1.0.jar", "tools/log-1.0.jar"])
@pytest.mark.parametrize("zipped", [False, True])
def test_a_jar_elsewhere_is_not_what_a_thin_jar_came_with(tmp_path, beside, zipped):
    files = {"app/pom.xml": pom("all", packaging="pom"), "app/api/pom.xml": pom("api", "org.lib:log", "org.lib:web"),
             "app/api/target/api-1.jar": make_jar("com.acme", "api", "1"), beside: make_jar("org.lib", "log", "1.0")}
    files, at = ({"api-1.zip": make_zip(files)}, "api-1.zip!/") if zipped else (files, "")
    assert left_out(scanned(tmp_path, files)) == {"Java": [f"{at}app/api/pom.xml"]}


@pytest.mark.parametrize("zipped", [False, True])
def test_a_jar_in_another_folder_of_the_delivery_is_not_what_it_came_with(tmp_path, zipped):
    files = {"api/pom.xml": pom("api", "org.lib:log", "org.lib:web"), "deploy/api/api-1.jar": make_jar("com.acme", "api", "1"),
             "deploy/tools/log-1.0.jar": make_jar("org.lib", "log", "1.0")}
    files, at = ({"all.zip": make_zip(files)}, "all.zip!/") if zipped else (files, "")
    assert left_out(scanned(tmp_path, files)) == {"Java": [f"{at}api/pom.xml"]}


def test_a_library_is_known_by_its_coordinates_and_by_its_file_name(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log", "org.lib:web"), "deploy/ROOT.war": make_zip({
        "WEB-INF/lib/renamed.jar": make_jar("org.lib", "log", "1.0"), "WEB-INF/lib/web-1.0.jar": make_jar("org.old", "website", "1.0")})}
    assert left_out(scanned(tmp_path, files)) == {}


def test_a_thin_jar_in_an_archive_of_the_repository_packs_nothing(tmp_path):
    files = {"api/build.gradle": "dependencies { implementation(libs.log) }", "api/build/libs/api.jar": make_jar()}
    assert left_out(scanned(tmp_path, {"api.zip": make_zip(files)})) == {"Java": ["api.zip!/api/build.gradle"]}


def test_a_jar_delivered_with_its_libraries_beside_it_has_them(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log", "org.lib:web"), "job/build.gradle": "dependencies { api(libs.log) }",
             "deploy/api-1.jar": make_jar("com.acme", "api", "1"), "deploy/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"),
             "deploy/job.jar": make_jar()}
    assert left_out(scanned(tmp_path, files)) == {}
    del files["deploy/lib/log-1.0.jar"]
    assert left_out(scanned(tmp_path / "2", files)) == {"Java": ["api/pom.xml", "job/build.gradle"]}


def test_a_thin_jar_does_not_make_the_libraries_of_another_project_its_own(tmp_path):
    files = {"a/pom.xml": pom("a", "org.lib:log"), "a/target/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"),
             "b/pom.xml": pom("b", "org.lib:log"), "deploy/b-1.jar": make_jar("com.acme", "b", "1")}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["b/pom.xml"]}


@pytest.mark.parametrize("place, jar, named", [
    ("api/build/libs/api-all.jar", shaded("api", "log"), False),
    ("api/build/libs/api.jar", packed("api", "log"), False),
    ("api/build/install/api/lib/log-1.0.jar", make_jar("org.lib", "log", "1.0"), False),
    ("deploy/ROOT.war", make_zip({"WEB-INF/lib/api.jar": make_jar(), "WEB-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")}), False),
    ("deploy/all.zip", make_zip({"api.jar": make_jar(), "log-1.0.jar": make_jar("org.lib", "log", "1.0")}), False),
    ("deploy/ROOT.war", make_zip({"WEB-INF/lib/api.jar": make_jar()}), True),
    ("api/build/libs/api.jar", make_jar(), True)])
@pytest.mark.parametrize("top", ["", "lib/"])
def test_what_a_catalog_names_came_with_any_build_that_packs_libraries(tmp_path, place, jar, named, top):
    files = {f"{top}api/build.gradle": "dependencies { implementation(libs.log) }", f"{top}{place}": jar}
    assert left_out(scanned(tmp_path, files)) == ({"Java": [f"{top}api/build.gradle"]} if named else {})


def test_a_folder_built_with_one_of_its_two_build_files_is_covered(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log"), "api/target/api.jar": packed("api", "log"),
             "api/build.gradle": "dependencies { api 'org.lib:log:1.0'\n api 'org.lib:b:1'\n api 'org.lib:c:1' }"}
    assert left_out(scanned(tmp_path, files)) == {}


def test_a_pom_without_anything_to_ship_is_not_named(tmp_path):
    files = {"parent/pom.xml": pom("parent", "org.lib:log", packaging="pom"), "none/pom.xml": pom("none"),
             "tests/pom.xml": pom("tests", "org.lib:junit@test", "org.lib:servlet@provided", "org.lib:tool@optional"),
             "tool/pom.xml": pom("tool", "org.projectlombok:lombok"),
             "bom/pom.xml": pom("bom", "org.lib:bom").replace("</artifactId><version>1.0</version>", "</artifactId><type>pom</type>"),
             "own/pom.xml": pom("own", "com.acme:none")}
    assert left_out(scanned(tmp_path, files)) == {}


ORDERS = pom("orders", "org.lib:log", "org.lib:web")
ORDERS_BY_IVY = ('<ivy-module version="2.0"><info organisation="com.acme" module="orders"/><dependencies>'
                 '<dependency org="org.lib" name="log" rev="1.0"/></dependencies></ivy-module>')


@pytest.mark.parametrize("name, text, asks", [
    ("pom.xml", ORDERS[:ORDERS.index("<dependencies>") + 90], {"*": None}), ("pom.xml", ORDERS[:-len("</project>")], {"*": None, "log": None, "web": None}),
    ("pom.xml", ORDERS[:60], {"*": None}), ("pom.xml", "", {"*": None}), ("pom.xml", "<html>", {"*": None}),
    ("pom.xml", ORDERS.encode("utf-16"), {"*": None}), ("pom.xml", pom("orders") + "<!-- </project> -->", None),
    ("ivy.xml", ORDERS_BY_IVY[:-len("</dependencies></ivy-module>")], {"*": None, "log": None}), ("ivy.xml", ORDERS_BY_IVY[:80], {"*": None}), ("ivy.xml", "", {"*": None})])
def test_a_build_file_that_is_cut_short_or_something_else_is_named(tmp_path, name, text, asks):
    """Nothing tells what is missing of it: with none of the libraries there, the project looked like one that has none."""
    result = scanned(tmp_path, {f"orders/{name}": text})
    assert left_out(result) == ({"Java": [f"orders/{name}"]} if asks else {})
    assert result["not_covered_asks"] == ({"Java": {f"app/orders/{name}": asks}} if asks else {})


def test_a_project_whose_build_file_is_cut_short_is_covered_by_what_was_built_from_it(tmp_path):
    whole = packed("orders", "log", "web")
    assert left_out(scanned(tmp_path, {"orders/pom.xml": ORDERS[:-len("</dependencies></project>")], "orders/target/orders-1.jar": whole})) == {}
    assert left_out(scanned(tmp_path / "2", {"orders/pom.xml": "", "orders/target/orders-1.jar": whole})) == {}
    # One that is for its modules is covered when one of these is.
    parent = pom("parent", packaging="pom").replace("</project>", "")
    files = {"pom.xml": parent, "orders/pom.xml": ORDERS, "orders/target/orders-1.jar": whole}
    assert left_out(scanned(tmp_path / "3", files)) == {}
    assert left_out(scanned(tmp_path / "4", {"pom.xml": parent, "orders/pom.xml": pom("orders")})) == {"Java": ["pom.xml"]}


def test_what_a_parent_among_the_inputs_requires_counts_for_its_modules(tmp_path):
    files = {"pom.xml": pom("parent", "org.lib:log", packaging="pom"), "api/pom.xml": pom("api", parent="parent")}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["api/pom.xml"]}


def test_a_jar_that_came_without_its_dependencies_does_not_speak_for_them(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log", "org.lib:web"), "api/target/api-1.jar": packed("api")}
    result = scanned(tmp_path, files)
    assert left_out(result) == {"Java": ["api/pom.xml"]}
    # Copied beside it, they are there.
    assert left_out(scanned(tmp_path, {"api/target/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")})) == {}


def test_libraries_kept_in_the_project_speak_for_it_when_they_are_all_there(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log", "org.lib:web"), "api/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["api/pom.xml"]}
    assert left_out(scanned(tmp_path, {"api/lib/web.jar": make_jar()})) == {}
    files["lib/web-1.0.jar"] = make_jar("org.lib", "web", "1.0")        # Some for all projects, some for this one.
    assert left_out(scanned(tmp_path / "2", files)) == {}


def test_the_jar_of_a_build_tools_wrapper_is_no_build(tmp_path):
    files = {"api/pom.xml": pom("api", "org.lib:log"), "api/.mvn/wrapper/maven-wrapper.jar": make_jar(),
             "job/build.gradle": "dependencies { implementation 'org.lib:log:1.0' }",
             "job/gradle/wrapper/gradle-wrapper.jar": make_jar()}
    assert left_out(scanned(tmp_path, files)) == {"Java": ["api/pom.xml", "job/build.gradle"]}


def test_build_files_that_are_not_a_projects_own_are_passed_over(tmp_path):
    text, script = pom("x", "org.lib:log"), "dependencies { implementation 'org.lib:log:1.0' }"
    files = {f"{at}/pom.xml": text for at in ("src/test/resources/demo", "src/main/resources/archetype-resources", "src/it/one",
                                              "target/classes/META-INF/maven/g/a", "META-INF/maven/g/a")}
    files |= {"none/pom.xml": pom("none"), "none/target/checkout/pom.xml": text}
    files |= {f"{at}/build.gradle": script for at in ("buildSrc", "ui/node_modules/native/android")}
    assert left_out(scanned(tmp_path, files)) == {}
    assert left_out(scanned(tmp_path, {"src/api/pom.xml": text})) == {"Java": ["src/api/pom.xml"]}


@pytest.mark.parametrize("script, named", [
    ("dependencies {\n  implementation 'org.lib:log:1.0'\n}", True),
    ("dependencies { runtimeOnly(\"org.lib:log:1.0\") }", True),
    ("dependencies { compile group: 'org.lib', name: 'log', version: '1.0' }", True),
    ("dependencies { implementation(libs.log) }", True),
    ("dependencies {\n  testImplementation 'org.lib:junit:1.0'\n  compileOnly 'org.lib:servlet:1.0'\n}", False),
    ("dependencies { implementation project(':core') }", False),
    ("dependencies { implementation(platform('org.lib:bom:1.0')) }", False),
    ("dependencies {\n  // implementation 'org.lib:log:1.0'\n /* api 'org.lib:log:1.0' */ }", False),
    ("dependencies { constraints { api('org.lib:log:1.0') { version { strictly '1.0' } } } }", False),
    ("dependencies { constraints { api('a:b:1') { version { strictly '1' } } }\n implementation 'org.lib:log:1.0' }", True),
    ('dependencies { implementation("org.lib", "log", "1.0") }', True),
    ("copy { from fileTree(dir: 'x', include: '**/*.jar') }\ndependencies { api 'org.lib:log:1.0' } // see https://x.org", True),
    ("buildscript { dependencies { classpath 'org.lib:plugin:1.0' } }", False),
    ("tasks.named('compile') { runtime = 'x' }", False)])
def test_a_gradle_build_file_is_named_for_what_it_ships(tmp_path, script, named):
    assert left_out(scanned(tmp_path, {"job/build.gradle.kts": script})) == ({"Java": ["job/build.gradle.kts"]} if named else {})


@pytest.mark.parametrize("stated, asks", [
    *((stated, "*") for stated in (
        "implementation deps.log", "implementation(Deps.log)", "implementation(mn.log.classic) { transitive = false }", "implementation(log)",
        "implementation rootProject.ext.deps.log", 'implementation rootProject.ext.deps["log"]', "implementation project.ext.log",
        'implementation "$deps.log"', 'api "${deps.log}"', 'implementation "org.lib:log_$scala:1.0"', '"implementation"(deps.log)',
        "releaseImplementation deps.log", "deps.each { implementation it }", "compile project(':core'), deps.log",
        "implementation(\n    deps.log\n  )")),
    *((stated, "log") for stated in (
        '"implementation"("org.lib:log:1.0")', 'add("implementation", "org.lib:log:1.0")', "modImplementation 'org.lib:log:1.0'",
        "releaseImplementation 'org.lib:log:1.0'", "shade 'org.lib:log:1.0'", "include(\"org.lib:log:1.0\")", "embed 'org.lib:log:1.0'",
        "compile([group: 'org.lib', name: 'log', version: '1.0'])", "compile project(':core'), 'org.lib:log:1.0'",
        "implementation('org.lib:log:[1.0,2)') { exclude group: 'org.lib', module: 'api' }", "implementation 'org.lib:log:' + version",
        "implementation(group = \"org.lib\", name = \"log\", version = versions.log)")),
    *((stated, "log web") for stated in (
        "compile(\n    'org.lib:log:1.0',\n    'org.lib:web:1.0'\n  )", "compile 'org.lib:log:1.0',\n    'org.lib:web:1.0'",
        "implementation 'org.lib:log', 'org.lib:web'", "implementation(['org.lib:log:1.0', 'org.lib:web:1.0'])",
        "compile([group: 'org.lib', name: 'log'], [group: 'org.lib', name: 'web', version: '1.0'])")),
    ("compile 'org.lib:log:1.0', deps.web", "* log"),
    *((stated, None) for stated in (
        "implementation(projects.core)", "implementation fileTree(dir: 'libs', include: ['*.jar'])", "implementation files('libs/a.jar')",
        "implementation gradleApi()", "implementation(platform(libs.bom))", "implementation enforcedPlatform(deps.bom)",
        "implementation rootProject", "implementation project(path: ':core', configuration: 'all')", "implementation sourceSets.main.output",
        "compile (project(':core')) { exclude module: 'api' }", "implementation rootProject.files('a.jar')", "compile project(':a'),\n    project(':b')",
        "implementation(testFixtures(project(':core')))", "debugImplementation deps.leaks", "testImplementation deps.junit",
        "androidTestImplementation deps.junit", "jmhImplementation deps.jmh", "compileOnlyApi deps.servlet", "kapt deps.dagger",
        "annotationProcessor deps.dagger", "modules { module('org.lib:api') { replacedBy('org.lib:log') } }"))])
def test_what_a_gradle_build_file_asks_for_is_read_however_it_is_written(tmp_path, stated, asks):
    """"*": more than it names, which is in another file or a variable."""
    result = scanned(tmp_path, {"job/build.gradle": f"apply plugin: 'java'\ndependencies {{\n  {stated}\n}}\n"})
    assert result.get("not_covered_asks", {}).get("Java") == (asks and {"app/job/build.gradle": dict.fromkeys(asks.split())})


LIBS = "dependencies { implementation 'org.lib:log:1.0' }"


@pytest.mark.parametrize("files, named", [
    # As Spring's repositories have them, which their settings.gradle says.
    ({"job/job.gradle": LIBS}, "job/job.gradle"), ({"job/job.gradle.kts": LIBS}, "job/job.gradle.kts"), ({"job/other.gradle": LIBS}, None),
    ({"job/build.gradle": "", "job/job.gradle": LIBS}, None), ({"gradle/libs.gradle": LIBS, "settings.gradle": "include 'job'"}, None),
    *(({"job/build.gradle": f"apply plugin: 'java'\n{applied}", "gradle/libs.gradle": LIBS}, "job/build.gradle") for applied in (
        'apply from: "$rootDir/gradle/libs.gradle"', "apply from: '../gradle/libs.gradle'", 'apply from: "${rootProject.projectDir}/gradle/libs.gradle"',
        "apply from: rootProject.file('gradle/libs.gradle')", "apply from : file('../gradle/libs.gradle')", 'apply(from = "../gradle/libs.gradle")')),
    ({"job/build.gradle": "apply from: 'a.gradle'", "job/a.gradle": "apply from: 'b.gradle'", "job/b.gradle": LIBS + "\napply from: 'a.gradle'"},
     "job/build.gradle"),
    ({"job/build.gradle": "// apply from: '../gradle/libs.gradle'\napply from: 'https://example.org/libs.gradle'", "gradle/libs.gradle": LIBS}, None)])
def test_a_gradle_module_has_what_the_scripts_it_applies_ask_for(tmp_path, files, named):
    result = scanned(tmp_path, files)
    assert result.get("not_covered_asks", {}).get("Java") == (named and {f"app/{named}": {"log": None}})
    if named:
        folder = named.rpartition("/")[0]
        assert left_out(scanned(tmp_path / "2", {**files, f"{folder}/build/libs/any.jar": packed("x", "log")})) == {}


def test_a_gradle_build_is_found_by_its_folder_or_by_all_it_names(tmp_path):
    script = "dependencies { implementation 'org.lib:log:1.0'\n implementation 'org.lib:web:1.0' }"
    whole = make_zip({"META-INF/MANIFEST.MF": "", "BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"),
                      "BOOT-INF/lib/web-1.0.jar": make_jar("org.lib", "web", "1.0")})
    half = make_zip({"META-INF/MANIFEST.MF": "", "BOOT-INF/lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")})
    for n, (place, jar, expected) in enumerate([
            ("job/build/libs/x.jar", whole, {}), ("x.jar", whole, {}), ("x.jar", half, {"Java": ["job/build.gradle"]}),
            # The jar of another project, which says so.
            ("x.jar", packed("other", "log", "web"), {"Java": ["job/build.gradle"]})]):
        assert left_out(scanned(tmp_path / str(n), {"job/build.gradle": script, place: jar})) == expected


@pytest.mark.parametrize("opening, named", [("subprojects {", []), ("allprojects {", []),
                                            ("configure(subprojects) {", []), ("if (true) {", ["build.gradle"])])
def test_what_a_gradle_file_gives_its_modules_is_theirs(tmp_path, opening, named):
    files = {"build.gradle": opening + " dependencies { implementation 'org.lib:left-out:1.0'\n api 'org.lib:log:1.0' } }",
             "job/build.gradle": "dependencies { implementation 'org.lib:web:1.0' }",
             "deploy/any.jar": make_zip({"META-INF/MANIFEST.MF": "", "BOOT-INF/lib/web-1.0.jar": make_jar("org.lib", "web", "1.0")})}
    assert left_out(scanned(tmp_path, files)) == ({"Java": named} if named else {})


def test_a_gradle_file_for_all_modules_is_covered_with_one_of_them(tmp_path):
    root = "subprojects { dependencies { implementation 'org.lib:log:1.0' } }"
    files = {"build.gradle": root, "job/build.gradle": "", "job/build/libs/job.jar": packed("x", "log")}
    assert left_out(scanned(tmp_path, files)) == {}
    assert left_out(scanned(tmp_path / "2", {"build.gradle": root, "job/build.gradle": ""})) == {"Java": ["build.gradle"]}
    # One that says so of a module by its name is as well.
    files["build.gradle"] = "project(':job') { dependencies { implementation 'org.lib:log:1.0' } }"
    assert left_out(scanned(tmp_path / "3", files)) == {}


@pytest.mark.parametrize("others", ["", "allprojects { repositories { mavenCentral() } }\n",
                                    "subprojects { dependencies { implementation 'org.lib:log:1.0' } }\n",
                                    "subprojects.findAll { it.name != 'x' }.each { p -> p.dependencies { api 'org.lib:log:1.0' } }\n"])
def test_what_a_gradle_file_asks_for_itself_is_not_there_with_a_module(tmp_path, others):
    own = "dependencies { implementation 'org.lib:log:1.0'\n implementation 'org.lib:deep:1.0' }"
    files = {"build.gradle": others + own, "job/build.gradle": "dependencies { implementation 'org.lib:log:1.0' }",
             "job/build/libs/job.jar": packed("x", "log")}
    assert left_out(scanned(tmp_path / "1", files)) == {"Java": ["build.gradle"]}
    assert left_out(scanned(tmp_path / "2", {**files, "build.gradle": others or "allprojects { }"})) == {}
    # Nor does another tool's project below have it.
    files = {"build.gradle": "subprojects { dependencies { implementation 'org.lib:deep:1.0' } }", "tools/pom.xml": pom("tools", "org.lib:log"),
             "tools/target/tools-1.jar": packed("tools", "log")}
    assert left_out(scanned(tmp_path / "3", files)) == {"Java": ["build.gradle"]}


@pytest.mark.parametrize("name, text", [
    ("pom.xml", "<project><artifactId>a</artifactId>" + "<build>" * 60_000), ("pom.xml", "<project>" + "<dependency>" * 40_000),
    ("pom.xml", "<project>" + "<!--" * 100_000), ("pom.xml", "<project>" + "<parent>" * 60_000),
    ("build.gradle", "/*" * 200_000), ("build.gradle", "constraints {" * 40_000), ("build.gradle", "'" * 400_001),
    ("build.gradle", "implementation" + "(" * 400_000), ("build.gradle", "implementation " * 30_000),
    *(("build.gradle", "dependencies {\n" + text) for text in (
        "implementation" + "(" * 400_000, "implementation " * 30_000, "implementation(\n" * 30_000, "implementation 'a:b:1',\n" * 30_000,
        "implementation(" + "name: 'a', " * 40_000, "implementation(" + "project(" * 60_000, "implementation '" + "a:" * 200_000,
        "a" * 400_000, "implementation(" + "'a'," * 100_000, "implementation " + "a." * 200_000, "dependencies {" * 40_000,
        "implementation '" + "project . " * 40_000, "implementation '" + "${}" * 100_000, "implementation '$" + "a." * 200_000)),
    ("build.gradle", "a = [" + "a" * 400_000), ("build.gradle", "a = [" + "a:" * 200_000), ("build.gradle", "ext." * 100_000), ("build.gradle", "a=[" * 100_000),
    ("gradle.properties", "a" * 400_000), ("gradle.properties", "a=" * 200_000), ("gradle.properties", " " * 400_000), ("gradle.properties", "a=\n" * 100_000)])
def test_a_build_file_of_unclosed_parts_is_read_in_time(name, text):
    started = time.process_time()
    java({"api/build.gradle": b"dependencies { implementation 'a:b:$c' }", f"api/{name}": text.encode()}, [])
    assert time.process_time() - started < 2


@pytest.mark.parametrize("name", ["build.number", "dependencyManagement-version", "profiles.active", "reporting.on"])
def test_a_property_named_like_a_section_does_not_open_one(tmp_path, name):
    extra = f"<properties><{name}>4</{name}></properties>"
    text = pom("api", "org.lib:log", extra=extra).replace("</project>", "".join(
        f"<{tag}></{tag}>" for tag in ("build", "dependencyManagement", "profiles", "reporting")) + "</project>")
    assert left_out(scanned(tmp_path, {"api/pom.xml": text})) == {"Java": ["api/pom.xml"]}


@pytest.mark.parametrize("folder", ["dist", None])
def test_a_large_repository_is_matched_in_time(folder):
    files = {f"s{n}/pom.xml": pom(f"s{n}", *(f"org.lib:lib{k}" for k in range(n % 40, n % 40 + 20))).encode() for n in range(300)}
    jars = [([(folder or f"s{n}/target") + f"/s{n}.jar!/BOOT-INF/lib/lib{k}-1.0.jar" for n in range(0, 300, 2)], ("org.lib", f"lib{k}", "1.0"), [])
            for k in range(60)]
    started = time.process_time()
    assert sorted(java(files, jars)[0]) == sorted(f"s{n}/pom.xml" for n in range(1, 300, 2))
    assert time.process_time() - started < 2.5     # 0.6 here, 1.5 on a slow machine; 3 if every jar is looked at for each module


def test_test_data_is_no_project(tmp_path):
    files = {"api/fixtures/pom.xml": pom("x", "org.lib:log"), "web/testdata/a/package.json": WEB,
             "web/src/__fixtures__/b/package.json": WEB}
    assert left_out(scanned(tmp_path, files)) == {}


# ---- npm ----

def test_a_front_end_without_a_lock_file_is_named_though_the_back_end_was_read(tmp_path, capsys):
    result = scanned(tmp_path, {"api.jar": packed("api", "log"), "web/package.json": WEB})
    assert left_out(result) == {"npm": ["web/package.json"]}
    assert any("app/web/package.json" in w and "lock file" in w and "not in this result" in w for w in result["warnings"])
    assert "npm: app/web/package.json" in capsys.readouterr().out


@pytest.mark.parametrize("manifest", [
    {"name": "x"}, {"type": "module"}, {"dependencies": {}}, {"dependencies": ["x"]}, {"dependencies": {"x": 1}}, [],
    {"dependencies": {"a": "file:../a", "b": "workspace:*", "c": "link:../c", "d": "./vendor/d", "e": "../e", "f": "~/f", "g": "/srv/g",
                      "h": "vendor/tools/h", "i": "portal:../i", "j": "C:\\\\work\\\\j", "k": "file:k-1.0.0.tgz"}},
    {"peerDependencies": {"react": "*"}}])
def test_a_package_json_that_takes_nothing_from_elsewhere_is_not_named(tmp_path, manifest):
    assert left_out(scanned(tmp_path, {"web/package.json": json.dumps(manifest)})) == {}


COMMIT = "0123456789abcdef0123456789abcdef01234567"
ADDRESSES = ["github:o/e", "o/e", "o/e#feature/x", "o/e#semver:^1.0", "git+https://example.com/o/e.git", "git+ssh://git@example.com/o/e.git#v1.0.0", "git@example.com:o/e.git",
             "https://example.com/e-1.0.0.tgz", "gitlab:o/e", "jsr:^1.0.0"]


@pytest.mark.parametrize("address", ADDRESSES)
@pytest.mark.parametrize("beside", [{}, {"axios": "^1.0.0"}])
def test_what_a_package_json_takes_from_an_address_is_asked_for_as_well(tmp_path, address, beside):
    """What such a package brings is nowhere either. The address may have a password in it."""
    result = scanned(tmp_path, {"web/package.json": {"name": "web", "dependencies": {"e": address, **beside}}})
    assert left_out(result) == {"npm": ["web/package.json"]}
    assert result["not_covered_asks"] == {"npm": {"app/web/package.json": {"e": None, **beside}}}
    # One in two places, of which one is the registry.
    twice = {"name": "web", "dependencies": {"e": "^1.0.0"}, "devDependencies": {"e": address}}
    assert scanned(tmp_path / "twice", {"web/package.json": twice})["not_covered_asks"] == {"npm": {"app/web/package.json": {"e": None}}}
    # A lock file that is from before.
    result = scanned(tmp_path / "locked", {"web/package.json": {"name": "web", "dependencies": {"e": address, "axios": "^1.0.0"}}, "web/package-lock.json": npm_lock("axios")})
    assert (left_out(result), missing(result)) == ({}, {"npm": {"web/package.json": {"e": None}}})
    assert not any(address in warning for warning in result["warnings"])


@pytest.mark.parametrize("lock, text", [
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "web", "dependencies": {"e": "github:o/e"}}, "node_modules/e": {
        "version": "1.0.0", "resolved": f"git+ssh://git@github.com/o/e.git#{COMMIT}"}}})),
    ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {"e": {"version": f"git+ssh://git@github.com/o/e.git#{COMMIT}", "from": "e@github:o/e"}}})),
    ("yarn.lock", f'# yarn lockfile v1\n\n\n"e@github:o/e":\n  version "1.0.0"\n  resolved "https://codeload.github.com/o/e/tar.gz/{COMMIT}"\n'),
    ("yarn.lock", '__metadata:\n  version: 8\n  cacheKey: 10\n\n"e@github:o/e":\n  version: 1.0.0\n'
                  f'  resolution: "e@https://github.com/o/e.git#commit={COMMIT}"\n  checksum: 10/aa\n  languageName: node\n  linkType: hard\n'),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      e:\n        specifier: github:o/e\n"
                       f"        version: https://codeload.github.com/o/e/tar.gz/{COMMIT}\n\npackages:\n\n  e@https://codeload.github.com/o/e/tar.gz/{COMMIT}:\n"
                       f"    resolution: {{tarball: https://codeload.github.com/o/e/tar.gz/{COMMIT}}}\n    version: 1.0.0\n\nsnapshots:\n\n"
                       f"  e@https://codeload.github.com/o/e/tar.gz/{COMMIT}: {{}}\n"),
    ("pnpm-lock.yaml", "lockfileVersion: '6.0'\n\ndependencies:\n  e:\n    specifier: github:o/e\n"
                       f"    version: github.com/o/e/{COMMIT}\n\npackages:\n\n  github.com/o/e/{COMMIT}:\n"
                       f"    resolution: {{tarball: https://codeload.github.com/o/e/tar.gz/{COMMIT}}}\n    name: e\n    version: 1.0.0\n    dev: false\n"),
    ("pnpm-lock.yaml", f"lockfileVersion: 5.4\n\nspecifiers:\n  e: github:o/e\n\ndependencies:\n  e: github.com/o/e/{COMMIT}\n\npackages:\n\n"
                       f"  github.com/o/e/{COMMIT}:\n    resolution: {{tarball: https://codeload.github.com/o/e/tar.gz/{COMMIT}}}\n    name: e\n    version: 1.0.0\n    dev: false\n"),
    ("node_modules/e/package.json", json.dumps({"name": "e", "version": "1.0.0"})),
    # The folder is called what the project calls it, whatever the package's own name.
    ("node_modules/e/package.json", json.dumps({"name": "e-of-o", "version": "1.0.0"})),
    ("node_modules/.package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"node_modules/e": {
        "version": "1.0.0", "resolved": f"git+ssh://git@github.com/o/e.git#{COMMIT}"}}}))])
def test_what_a_lock_file_has_from_an_address_is_not_missing(tmp_path, lock, text):
    result = scanned(tmp_path, {"web/package.json": {"name": "web", "dependencies": {"e": "github:o/e"}}, f"web/{lock}": text})
    assert (left_out(result), missing(result)) == ({}, {})


def test_an_installed_front_end_is_covered(tmp_path):
    files = {"web/package.json": {**WEB, "devDependencies": {"vite": "^5"}},
             "web/node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}
    assert left_out(scanned(tmp_path, files)) == {}


def test_a_lock_file_above_covers_what_it_lists(tmp_path):
    """One for the repository's own tools is not the front end's."""
    tools = {"name": "root", "lockfileVersion": 3, "packages": {"": {}, "node_modules/husky": {"version": "9.0.0"}}}
    root = {"name": "root", "devDependencies": {"husky": "^9"}}
    assert left_out(scanned(tmp_path, {"package.json": root, "package-lock.json": tools, "web/package.json": WEB})) == {
        "npm": ["web/package.json"]}
    # A workspace is locked there; so is what the lock file has all of, though nothing says that it is one (pnpm).
    for project, lock, taken in (({**root, "workspaces": ["web"]}, tools, {}), (root, LOCK, {"npm": ["web/package.json"]}),
                                 ({**root, "workspaces": ["web"]}, LOCK, {})):
        result = scanned(tmp_path, {"package.json": project, "package-lock.json": lock})
        assert (left_out(result), taken_for_covered(result)) == ({}, taken)
        assert result["covered_from_elsewhere"] == {"npm": ["app/web/package.json"]}
    scanned(tmp_path, {"package.json": root})
    more = {"dependencies": {"axios": "^1.0.0", "vue": "^3.0.0"}}
    assert left_out(scanned(tmp_path, {"web/package.json": more})) == {"npm": ["web/package.json"]}
    # Nor is one nobody could read, which has a warning of its own, and a package that is not the registry's is listed.
    listed = {**LOCK, "packages": {**LOCK["packages"], "node_modules/vue": {
        "version": "3.0.0", "resolved": "git+ssh://git@example.com/vue.git#0123456789012345678901234567890123456789"}}}
    assert left_out(scanned(tmp_path, {"package-lock.json": listed})) == {}
    assert left_out(scanned(tmp_path, {"package-lock.json": "{" + " " * 3000})) == {}


@pytest.mark.parametrize("asked, named", [
    ("^1.0.0", False), ("1.x || ^2", False), ("latest", False), ("catalog:", False), ("npm:axios@1", False),
    ("^2.0.0", True), ("~1.1", True), ("npm:axios@^2.0.0", True)])
@pytest.mark.parametrize("above", [
    {"package-lock.json": LOCK}, {"yarn.lock": '# yarn lockfile v1\n\n\naxios@^1.0.0:\n  version "1.0.0"\n'},
    {"node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}])
def test_a_version_that_is_not_asked_for_does_not_cover_a_project(tmp_path, asked, named, above):
    """A project of its own below another that uses the same package: what it has is not known."""
    files = {"package.json": WEB, "admin/package.json": {"name": "admin", "dependencies": {"axios": asked}}, **above}
    assert left_out(scanned(tmp_path, files)) == ({"npm": ["admin/package.json"]} if named else {})
    # The project above can set the versions of its workspaces, whatever they ask for.
    if "yarn.lock" in above or "package-lock.json" in above:
        assert left_out(scanned(tmp_path, {"package.json": {**WEB, "workspaces": ["*"]}})) == {}


def test_a_pnpm_lock_file_covers_the_projects_it_names(tmp_path):
    lock = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  'packages/a':\n    dependencies:\n      axios:\n"
            "        specifier: ^1.0.0\n        version: 2.0.0\n\npackages:\n\n  axios@2.0.0:\n    resolution: {integrity: sha512-x}\n\n"
            "snapshots:\n\n  axios@2.0.0: {}\n")
    files = {"package.json": {"name": "root"}, "pnpm-lock.yaml": lock, "packages/a/package.json": WEB, "packages/b/package.json": WEB}
    assert left_out(scanned(tmp_path, files)) == {"npm": ["packages/b/package.json"]}


def test_the_lock_file_of_a_rush_repository_covers_the_projects_it_names(tmp_path):
    """It is in a folder of its own, and names the projects from there."""
    lock = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  ../../../apps/shop:\n    dependencies:\n      axios:\n"
            "        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n  axios@1.0.0:\n    resolution: {integrity: sha512-x}\n\n"
            "snapshots:\n\n  axios@1.0.0: {}\n")
    files = {"common/config/rush/pnpm-lock.yaml": lock, "apps/shop/package.json": WEB, "apps/new/package.json": WEB}
    assert left_out(scanned(tmp_path, files)) == {"npm": ["apps/new/package.json"]}


def test_packages_installed_above_cover_what_is_all_there(tmp_path):
    files = {"web/package.json": {**WEB, "devDependencies": {"vite": "^5"}},
             "node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}
    result = scanned(tmp_path, files)
    # That is where node looks for them, unless it came without its own.
    assert (left_out(result), taken_for_covered(result)) == ({}, {"npm": ["web/package.json"]})
    result = scanned(tmp_path, {"package.json": {"name": "root", "workspaces": ["web"]}})
    assert (left_out(result), taken_for_covered(result)) == ({}, {})
    assert left_out(scanned(tmp_path, {"web/package.json": {"dependencies": {"axios": "1", "vue": "3"}}})) == {"npm": ["web/package.json"]}


@pytest.mark.parametrize("own, lacks", [({"package-lock.json": True}, True), ({"node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}, False)])
@pytest.mark.parametrize("root, above, its", [
    ({"name": "root"}, "package-lock.json", False), ({"name": "root", "workspaces": ["web"]}, "package-lock.json", True),
    ({"name": "root"}, "node_modules/left-pad/package.json", True)])
def test_a_lock_file_above_is_not_that_of_a_project_with_its_own(tmp_path, own, lacks, root, above, its):
    """Node looks for packages in the folders above, and nobody does so for lock files."""
    files = {"package.json": root, above: npm_lock("left-pad") if above == "package-lock.json" else {"name": "left-pad", "version": "1.0.0"},
             "web/package.json": {"dependencies": {"axios": "^1.0.0", "left-pad": "^1.0.0"}},
             **{f"web/{at}": npm_lock("axios") if content is True else content for at, content in own.items()}}
    assert missing(scanned(tmp_path, files)) == ({"npm": {"web/package.json": {"left-pad": "^1.0.0"}}} if lacks and not its else {})


@pytest.mark.parametrize("at, reached", [
    ("axios", True), ("host/node_modules/axios", False), ("@acme/host/node_modules/axios", False),
    # pnpm has them all in a folder of its own, with links to them; so do npm's linked installs, and yarn's.
    (".pnpm/axios@1.0.0/node_modules/axios", True), (".store/axios@1.0.0-ab/node_modules/axios", True)])
def test_what_is_installed_for_another_package_is_not_there_for_a_project(tmp_path, at, reached):
    """Node looks in the folders above, not in those of the packages there."""
    installed = {f"node_modules/{at}/package.json": {"name": "axios", "version": "1.0.0"}}
    lacking = {} if reached else {"npm": {"package.json": {"axios": "^1.0.0"}}}
    assert missing(scanned(tmp_path / "own", {"package.json": WEB, **installed})) == lacking
    below = scanned(tmp_path / "below", {"web/package.json": WEB, **installed})
    assert left_out(below) == ({} if reached else {"npm": ["web/package.json"]})
    # One with a part of what it asks for, the rest being packed into its scripts.
    asks = {"web/package.json": {"dependencies": {**WEB["dependencies"], "vue": "3"}}, "web/node_modules/vue/package.json": {"name": "vue", "version": "3.0.0"}}
    lacking = {} if reached else {"npm": {"web/package.json": {"axios": "^1.0.0"}}}
    assert missing(scanned(tmp_path / "part", {**asks, **installed})) == lacking


def test_what_a_project_asks_for_that_is_not_known_or_not_there_is_not_taken_for_covered(tmp_path):
    above = {"node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}
    assert left_out(scanned(tmp_path / "a", {"web/package.json": '{"dependencies": ', **above})) == {"npm": ["web/package.json"]}
    assert left_out(scanned(tmp_path / "b", {"web/package.json": {"devDependencies": {"vite": "^5"}}, **above})) == {
        "npm": ["web/package.json"]}


def test_what_npm_may_leave_out_is_not_waited_for(tmp_path):
    files = {"web/package.json": {**WEB, "optionalDependencies": {"fsevents": "^2"}},
             "node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}
    assert left_out(scanned(tmp_path, files)) == {}


def test_what_npm_may_leave_out_is_asked_for_all_the_same(tmp_path):
    files = {"web/package.json": {"name": "web", "optionalDependencies": {"fsevents": "^2"}}}
    assert left_out(scanned(tmp_path, files)) == {"npm": ["web/package.json"]}


def test_a_front_end_in_the_sources_of_a_java_project_is_one_and_test_data_there_is_not(tmp_path):
    files = {f"src/{at}/package.json": WEB for at in ("main/webapp", "main/frontend", "test/resources/sample", "it/web", "main/Fixtures/a")}
    assert left_out(scanned(tmp_path, files)) == {"npm": ["src/main/frontend/package.json", "src/main/webapp/package.json"]}


def test_packages_of_the_repository_itself_need_no_lock_file(tmp_path):
    files = {"a/package.json": {"name": "@acme/a", "dependencies": {"@acme/b": "^1.0.0"}}, "b/package.json": {"name": "@acme/b"}}
    assert left_out(scanned(tmp_path, files)) == {}


def test_an_alias_is_looked_for_under_the_name_of_what_it_installs(tmp_path):
    files = {"package.json": {"name": "root"}, "package-lock.json": LOCK,
             "web/package.json": {"dependencies": {"http": "npm:axios@^1.0.0"}}}
    assert left_out(scanned(tmp_path, files)) == {}


def test_a_lock_file_that_could_not_be_read_is_said_to_be_that(tmp_path):
    result = scanned(tmp_path, {"web/package.json": WEB, "web/package-lock.json": "{" + " " * 3000})
    assert left_out(result) == {} and any("cannot be read as JSON" in w for w in result["warnings"])


def test_the_projects_nearest_the_top_are_named_first(tmp_path):
    files = {f"{at}/package.json": {"dependencies": {"x": "1"}} for at in ("a/b/c/fixture", "a/b/other", "a/b/third", "web")}
    result = scanned(tmp_path, files)
    warning, = [w for w in result["warnings"] if "lock file" in w and "app/" in w]
    assert "(app/web/package.json, app/a/b/other/package.json, app/a/b/third/package.json and 1 more)" in warning


SBT = """name := "shop"
// "org.lib" % "old" % "1.0"
lazy val api = project.settings(libraryDependencies ++= Seq("org.lib" %% "cats-core" % "2.9.0", "org.lib" % "one" % oneVersion,
  "org.lib" %% "scalatest" % "3.2" % Test, "org.lib" % "servlet-api" % "4" % "provided"))
"""


IVY = """<ivy-module version="2.0"><info organisation="acme" module="shop"/>
<!-- <dependency org="org.old" name="old" rev="1.0"/> -->
<dependencies>
  <dependency org="org.lib" name="log" rev="1.0" conf="compile->default"/>
  <dependency org='org.lib' rev='latest.release' name='web'/>
  <dependency org="junit" name="junit" rev="4.12" conf="test->default"/>
</dependencies></ivy-module>"""


@pytest.mark.parametrize("files, named", [
    ({}, True),
    ({"lib/log-1.0.jar": make_jar("org.lib", "log", "1.0")}, True),
    ({"lib/log-1.0.jar": make_jar("org.lib", "log", "1.0"), "lib/web-3.0.jar": make_jar("org.lib", "web", "3.0")}, False)])
def test_an_ivy_project_is_named_unless_its_libraries_are_there(tmp_path, files, named):
    assert left_out(scanned(tmp_path, {"shop/ivy.xml": IVY, **{f"shop/{at}": data for at, data in files.items()}})) == (
        {"Java": ["shop/ivy.xml"]} if named else {})


def test_an_ivy_file_that_asks_for_nothing_that_ships_is_not_named(tmp_path):
    assert left_out(scanned(tmp_path, {"ivy.xml": IVY.replace('conf="compile->default"', 'conf="test"').replace("rev='latest.release'", 'conf="test"')})) == {}


def test_an_sbt_project_is_named_unless_its_libraries_are_there(tmp_path):
    assert left_out(scanned(tmp_path / "a", {"build.sbt": SBT, "project/plugins.sbt": 'addSbtPlugin("a" % "b" % "1")'})) == {"Java": ["build.sbt"]}
    built = {f"target/universal/stage/lib/org.lib.{name}-2.9.0.jar": make_jar("org.lib", name, "2.9.0") for name in ("cats-core_2.13", "x")}
    assert left_out(scanned(tmp_path / "b", {"build.sbt": SBT, **built})) == {}
    assert left_out(scanned(tmp_path / "c", {"build.sbt": "libraryDependencies ++= Dependencies.all\n"})) == {"Java": ["build.sbt"]}
    assert left_out(scanned(tmp_path / "d", {"build.sbt": 'name := "shop"\n'})) == {}
    other = {f"target/universal/stage/lib/{name}.jar": make_jar("org.lib", name, "1.0") for name in ("shop", "y", "z")}
    assert left_out(scanned(tmp_path / "f", {"build.sbt": SBT, **other})) == {"Java": ["build.sbt"]}
    commented = 'name := "shop" // libraryDependencies += "a" % "b" % "1"\n/* "a" % "c" % "1" */\n'
    assert left_out(scanned(tmp_path / "e", {"build.sbt": commented})) == {}


# ---- Python ----

ASKS = '[project]\nname = "api"\ndependencies = ["django>=1.0,<2", "tomli; python_version < \'3.11\'"]\n'
SETUP = "from setuptools import setup\nsetup(name='api', install_requires=['django>=1.0'], extras_require={'x': ['celery']})\n"
DYNAMIC = '[project]\nname = "api"\ndynamic = ["dependencies"]\n'
UV_LOCK = 'version = 1\n[[package]]\nname = "api"\nversion = "1"\nsource = { virtual = "." }\n'
PIPFILE_LOCK = '{"_meta": {}, "default": {"flask": {"version": "==1.0"}}}'


@pytest.mark.parametrize("files", [
    {"pyproject.toml": ASKS, "requirements-dev.txt": "pytest==8.0.0\n"},
    {"pyproject.toml": ASKS, "requirements-docs.txt": "sphinx==8.0.0\n", "requirements.txt": "-r requirements-docs.txt\n"},
    {"setup.py": SETUP, "requirements.txt": "-e .\n"}, {"setup.py": SETUP},
    # What it asks for is put together when it runs, and what is beside it is for the developer, or is the project.
    {"setup.py": "from setuptools import setup\nsetup(install_requires=read('x.txt'))\n", "requirements-dev.txt": "pytest==8.0.0\n"},
    {"setup.py": "from setuptools import setup\nsetup(**about)\n", "requirements.txt": "-e .\n"},
    {"pyproject.toml": '[project]\nname = "api"\ndynamic = ["dependencies"]\n', "requirements-test.txt": "pytest==8.0.0\n"},
    {"pyproject.toml": "[tool.poetry.dependencies]\npython = '^3.10'\ndjango = '^1.0'\n"},
    {"pyproject.toml": "[tool.poetry.group.main.dependencies]\ndjango = '^1.0'\n", "requirements.txt": "flask==1.0\n"},
    {"pyproject.toml": "[dependency-groups]\ndev = ['pytest']\n"}, {"pyproject.toml": "[project\n"},
    {"Pipfile": "[packages]\ndjango = '*'\n[dev-packages]\npytest = '*'\n", "requirements.txt": "pytest==8.0.0\n"},
    {"setup.cfg": "[metadata]\nname = api\n[options]\ninstall_requires =\n  django>=1.0\n  six\n"},
    {"setup.cfg": "[options]\ninstall_requires = file: deps.txt\n"},
    {"pyproject.toml": "[project]\ndependencies = ['django']\n[tool.pixi.project]\n", "requirements.txt": "flask==1.0\n"},
    {"pyproject.toml": "[tool.pixi.dependencies]\ndjango = '*'\n"}, {"pyproject.toml": "[tool.flit.metadata]\nrequires = ['django']\n"},
    {"pyproject.toml": "[project]\ndependencies = ['django']\n[project.optional-dependencies]\nx = ['django']\ny = 1\n"},
    {"pyproject.toml": "[tool.poetry.dependencies]\ndjango = {version = '*', optional = false}\n"},
    {"setup.py": "print('building')\n" + SETUP}, {"Pipfile": "[dev-packages]\npytest = '*'\n"},
    {"environment.yml": "dependencies:\n- django\n", "requirements.txt": "flask==1.0\n"}, {"environment.yml": "dependencies: [django]\n"},
    {"pyproject.toml": "[project]\ndependencies = [\"tomli; python_version < '3.11'\"]\n", "requirements.txt": "flask==1.0\n"},
    {"requirements.in": "django\n"}, {"requirements/base.in": "django>=1\n", "requirements/dev.txt": "pytest==8.0.0\n"},
    # A repository's name is not always that of the package in it, and another one's file does not make up for it.
    {"requirements.in": "git+https://github.com/example/thing-py\n"}, {"requirements.in": "git+https://github.com/example/thing-py\n", "dev-requirements.txt": "six==1.0.0\n"},
    {"pyproject.toml": DYNAMIC, "requirements/dev/base.txt": "pytest==8.0.0\n"},
    {"environment.yml": "name: api\nchannels:\n  - defaults\ndependencies:\n  - python=3.11\n  - pip:\n    - django==1.0.0\n"},
    {"environment.yaml": "dependencies:\n- conda-forge::numpy=1.26\n"},
    # A list that is added to does not tell what is in it in the end.
    {"setup.py": "from setuptools import setup\nNEEDS = []\nNEEDS.extend(open('deps.txt'))\nsetup(install_requires=NEEDS)\n"},
    {"setup.py": "from setuptools import setup\nNEEDS = []\nif True:\n    NEEDS += ['django']\nsetup(install_requires=NEEDS)\n"},
    {"setup.py": "from setuptools import setup\nNEEDS = []\nread_into(NEEDS)\nsetup(install_requires=NEEDS)\n"},
    {"setup.py": "from setuptools import setup\nNEEDS = ['django']\nNEEDS.append(more())\nsetup(install_requires=NEEDS)\n", "requirements.txt": "flask==1.0\n"},
    {"pyproject.toml": "[project]\nname = 'api'\n[tool.hatch.envs.default]\ndependencies = ['django']\n"},
    {"pyproject.toml": "[project]\nname = 'api'\n[tool.hatch.envs.test]\nextra-dependencies = ['pytest']\n"},
    {"pixi.toml": "[dependencies]\npython = '*'\ndjango = '*'\n", "requirements.txt": "flask==1.0\n"},
    {"pixi.toml": "[feature.web.pypi-dependencies]\ndjango = '*'\n"}, {"pixi.toml": "[dependencies\n"},
    # A lock file is for the project file that its tool reads.
    {"environment.yml": "dependencies:\n- django\n", "Pipfile.lock": PIPFILE_LOCK}, {"pyproject.toml": ASKS, "Pipfile.lock": PIPFILE_LOCK},
    {"requirements.in": "django\n", "poetry.lock": '[[package]]\nname = "flask"\nversion = "1.0"\n[metadata]\nlock-version = "2.0"\n'},
    {"Pipfile": "[packages]\ndjango = '*'\n", "poetry.lock": '[[package]]\nname = "flask"\nversion = "1.0"\n[metadata]\nlock-version = "2.0"\n'},
    # It says that it is for the project here, which is another file's to tell of.
    {"environment.yml": "dependencies:\n- django\n", "uv.lock": UV_LOCK, "pyproject.toml": '[project]\nname = "api"\n'},
    {"Pipfile": "[packages]\ndjango = '*'\n", "uv.lock": UV_LOCK},
    # What is added to the list.
    {"setup.py": "from setuptools import setup\nNEEDS = ['flask']\nNEEDS += ['django']\nsetup(install_requires=NEEDS)\n", "requirements.txt": "flask==1.0\n"},
    {"setup.py": "from setuptools import setup\nNEEDS = ['flask']\nNEEDS.extend(('django', 'six'))\nsetup(install_requires=NEEDS)\n", "requirements.txt": "flask==1.0\n"},
    {"setup.py": "from setuptools import setup\nNEEDS = []\nNEEDS.append('django>=1')\nsetup(install_requires=NEEDS)\n", "requirements.txt": "flask==1.0\n"},
    # An environment without a package of the project's.
    {"pyproject.toml": DYNAMIC, ".venv/lib/python3.12/site-packages/pip-24.0.dist-info/METADATA": "Name: pip\nVersion: 24.0\n"}])
def test_a_python_project_is_named_when_what_it_asks_for_is_nowhere(tmp_path, files):
    named = next(iter(files))
    assert left_out(scanned(tmp_path, {f"api/{at}": text for at, text in files.items()})) == {"Python": [f"api/{named}"]}


@pytest.mark.parametrize("files", [
    {"pyproject.toml": ASKS, "requirements.txt": "Django==1.0.0\n"},
    {"pyproject.toml": ASKS, "requirements.txt": "-r base.txt\n", "base.txt": "", "requirements/prod.txt": "django==1.0.0\n"},
    {"pyproject.toml": ASKS, "requirements.txt": "django>=1.0\n"},     # which is told of the requirements file
    {"pyproject.toml": ASKS, "uv.lock": 'version = 1\n[[package]]\nname = "other"\nversion = "1"\n'},
    {"pyproject.toml": ASKS, ".venv/lib/python3.12/site-packages/django-1.0.0.dist-info/METADATA": "Name: django\nVersion: 1.0.0\n"},
    {"setup.py": SETUP, "requirements.txt": "django==1.0.0\n-e .\n"},
    {"setup.py": "from setuptools import setup\nsetup(install_requires=read('requirements.txt'))\n", "requirements.txt": "six==1.0.0\n"},
    {"setup.py": "import setuptools\nsetuptools.setup()\n", "setup.cfg": "[options]\npackages = find:\n",
     "pyproject.toml": "[build-system]\nrequires = ['setuptools']\n"},
    # Settings of tools, and no project that asks for anything.
    {"pyproject.toml": "[tool.black]\nline-length = 120\n", "setup.cfg": "[flake8]\nmax-line-length = 120\n"},
    {"pyproject.toml": '[project]\nname = "api"\n'}, {"environment.yml": "name: production\nurl: https://example.org\n"},
    {"requirements.in": "django\n", "requirements.txt": "django==1.0.0\nsqlparse==0.1\n"},
    # In a file that another takes in.
    {"pyproject.toml": ASKS, "requirements.txt": "-r deps/requirements-a.txt\n", "deps/requirements-a.txt": "-r requirements-b.txt\n",
     "deps/requirements-b.txt": "django==1.0.0\n"},
    {"requirements.in": "django\n==1.0\n", "requirements.txt": "django==1.0.0\n"},
    # What pip-compile makes of it has the name that the package itself states.
    {"requirements.in": "django\nhttps://github.com/example/thing-py/archive/refs/tags/v0.3.5.zip\n",
     "requirements.txt": "django==1.0.0\nthing @ https://github.com/example/thing-py/archive/refs/tags/v0.3.5.zip\n"},
    {"requirements.in": "-e git+https://github.com/example/thing-py\n",
     "requirements.txt": "-e git+https://github.com/example/thing-py@4d1b0a5#egg=thing\n"},
    {"pyproject.toml": ASKS, "requirements/prod/base.txt": "django==1.0.0\n"}, {"pyproject.toml": DYNAMIC, "requirements/prod/base.txt": "django==1.0.0\n"},
    {"environment.yml": "channels:\n- conda-forge\ndependencies:\n- django\n", "requirements.txt": "django==1.0.0\n"},
    # Those for developers, and those that it can do without, are not missed.
    {"Pipfile": "[packages]\ndjango = '*'\n[dev-packages]\npytest = '*'\n", "requirements.txt": "django==1.0.0\n"},
    {"pyproject.toml": ASKS + "[project.optional-dependencies]\nx = ['celery']\n[dependency-groups]\ndev = ['pytest']\n", "requirements.txt": "django==1.0.0\n"},
    {"pyproject.toml": "[tool.poetry.dependencies]\ndjango = '*'\ncelery = {version = '*', optional = true}\n", "requirements.txt": "django==1.0.0\n"},
    {"pyproject.toml": "[project.optional-dependencies]\nx = ['celery']\n[dependency-groups]\ndev = ['pytest']\n", "requirements.txt": "pytest==8.0.0\n"},
    {"environment.yml": "dependencies:\n  - python=3.11\n  - pip:\n    - -r requirements.txt\n", "requirements.txt": "django==1.0.0\n"},
    {"setup.py": "from setuptools import setup\nNEEDS = ['django']\nprint(len(NEEDS))\nsetup(install_requires=NEEDS, extras_require={'x': NEEDS})\n",
     "requirements.txt": "django==1.0.0\n"},
    # Which may be for another system, or for a Python that is not in use.
    {"setup.py": "from setuptools import setup\nNEEDS = ['django']\nif old:\n    NEEDS.append('dataclasses')\nOTHERS.append('six')\nsetup(install_requires=NEEDS)\n",
     "requirements.txt": "django==1.0.0\n"}, {"setup.py": SETUP, "uv.lock": UV_LOCK},
    {"pyproject.toml": ASKS, "reqs/base.txt": "django==1.0.0\n"}, {"pyproject.toml": DYNAMIC, "requirement/base.txt": "django==1.0.0\n"},
    {"pyproject.toml": DYNAMIC, ".venv/lib/python3.12/site-packages/django-1.0.0.dist-info/METADATA": "Name: django\nVersion: 1.0.0\n"},
    {"pyproject.toml": DYNAMIC, "poetry.lock": '[[package]]\nname = "flask"\nversion = "1.0"\n[metadata]\nlock-version = "2.0"\n'}, {"setup.py": "import setuptools\nsetuptools.setup(**about)\n", "Pipfile.lock": PIPFILE_LOCK},
    {"environment.yml": "dependencies:\n- flask\n", "Pipfile.lock": PIPFILE_LOCK}, {"Pipfile": "[packages]\ndjango = '*'\n", "Pipfile.lock": PIPFILE_LOCK},
    {"pixi.toml": "[tasks]\nstart = 'x'\n[dependencies]\npython = '*'\n"}, {"pixi.toml": "[dependencies]\ndjango = '*'\n", "requirements.txt": "django==1.0.0\n"}])
def test_a_python_project_is_not_named_when_what_it_asks_for_is_listed(tmp_path, files):
    assert left_out(scanned(tmp_path, {f"api/{at}": text for at, text in files.items()})) == {}


def test_a_lock_file_above_covers_the_python_projects_whose_packages_it_has(tmp_path):
    lock = 'version = 1\n[[package]]\nname = "django"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'
    files = {"uv.lock": lock, "tool/uv.lock": lock.replace("django", "celery"), "packages/a/pyproject.toml": ASKS,
             "packages/b/pyproject.toml": '[project]\nname = "b"\ndependencies = ["api", "django"]\n',
             "packages/c/pyproject.toml": '[project]\nname = "c"\ndependencies = ["celery"]\n',
             "packages/d/pyproject.toml": '[tool.poetry]\nname = "d"\n[tool.poetry.dependencies]\ndjango = "*"\n',
             "packages/e/pyproject.toml": '[project]\nname = "e"\ndependencies = ["d", "django"]\n'}
    result = scanned(tmp_path, files)
    assert left_out(result) == {"Python": ["packages/c/pyproject.toml"]}
    assert taken_for_covered(result) == {"Python": [f"packages/{name}/pyproject.toml" for name in "abde"]}
    # Not where it says that it is for them.
    member = '[[package]]\nname = "b"\nversion = "1"\nsource = { editable = "packages/b" }\n'
    result = scanned(tmp_path, {"uv.lock": lock + member, "packages/.venv/lib/python3.12/site-packages/django-1.0.0.dist-info/METADATA":
                                "Name: django\nVersion: 1.0.0\n", "packages/c/pyproject.toml": ASKS})
    everyone = {"Python": [f"packages/{name}/pyproject.toml" for name in "abcde"]}
    assert (left_out(result), taken_for_covered(result)) == ({}, {"Python": [at for at in everyone["Python"] if "/b/" not in at]})
    assert result["covered_from_elsewhere"] == {"Python": [f"app/{at}" for at in everyone["Python"]]}


@pytest.mark.parametrize("asked, named", [
    ('"django"', False), ('"django>=1.0"', False), ('"django==1.0.0"', False), ('"django==2.0"', True), ('"django>=1.5,<3"', True),
    ('"django @ git+https://example.com/django.git"', False),
    ("\"django==2.0; python_version >= '3.10'\", \"django==1.0; python_version < '3.10'\"", False)])
@pytest.mark.parametrize("above, for_it", [
    ({"poetry.lock": '[[package]]\nname = "django"\nversion = "1.0.0"\n[metadata]\nlock-version = "2.0"\n'}, False),
    ({".venv/lib/python3.12/site-packages/django-1.0.0.dist-info/METADATA": "Name: django\nVersion: 1.0.0\n"}, False),
    # It is installed there itself, or the lock file says so.
    ({f".venv/lib/python3.12/site-packages/{name}-1.0.0.dist-info/METADATA": f"Name: {name}\nVersion: 1.0.0\n" for name in ("django", "api")}, True),
    ({"uv.lock": UV_LOCK + '[[package]]\nname = "api"\nversion = "1"\nsource = { editable = "api" }\n'}, True),
    # Nor does a list of its own have to be the newest.
    ({"api/requirements.txt": "django==1.0.0\n"}, True)])
def test_a_version_that_is_not_asked_for_does_not_cover_a_python_project(tmp_path, asked, named, above, for_it):
    files = {"api/pyproject.toml": f'[project]\nname = "api"\ndependencies = [{asked}]\n', **above}
    assert left_out(scanned(tmp_path, files)) == ({"Python": ["api/pyproject.toml"]} if named and not for_it else {})


@pytest.mark.parametrize("own, taken", [("", True), ("api", False)])
def test_an_environment_that_has_what_a_project_asks_for_is_its_own_when_the_project_is_in_it(tmp_path, own, taken):
    place = "job/lib/python3.12/site-packages/{}-1.0.dist-info/METADATA"
    files = {"api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["django"]\n',
             **{place.format(name): f"Name: {name}\nVersion: 1.0\n" for name in ("django", own) if name}}
    result = scanned(tmp_path, files)
    assert result["covered_from_elsewhere"] == {"Python": ["app/api/pyproject.toml"]}
    assert taken_for_covered(result) == ({"Python": ["api/pyproject.toml"]} if taken else {})


@pytest.mark.parametrize("place, itself, taken", [
    (".venv", "", False), ("venv", "", False), ("my-env", "", False), ("python", "", False), ("shop-1.0", "", True), ("shop-1.0", "api", False)])
def test_an_environment_in_the_folder_of_a_project_that_may_be_an_application_of_its_own(tmp_path, place, itself, taken):
    files = {"pyproject.toml": '[project]\nname = "api"\ndependencies = ["django>=1"]\n',
             **{f"{place}/lib/python3.12/site-packages/{name}-1.0.dist-info/METADATA": f"Name: {name}\nVersion: 1.0\n" for name in ("django", itself) if name}}
    result = scanned(tmp_path, files)
    assert (left_out(result), taken_for_covered(result)) == ({}, {"Python": ["pyproject.toml"]} if taken else {})


def test_an_application_in_the_folder_of_a_project_does_not_cover_it_with_a_version_that_it_does_not_accept(tmp_path):
    files = {"api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["django<2"]\n',
             "api/{}/lib/python3.12/site-packages/django-2.0.dist-info/METADATA": "Name: django\nVersion: 2.0\n"}

    def told(name, place, **more):
        result = scanned(tmp_path / name, {at.format(place): text for at, text in files.items()} | more)
        return left_out(result), taken_for_covered(result), missing(result)
    assert told("application", "shop-1.0") == ({"Python": ["api/pyproject.toml"]}, {}, {})
    # What is the project's own is so in whatever version.
    behind = ({}, {}, {"Python": {"api/pyproject.toml": {"django": "<2"}}})
    assert told("own", ".venv") == behind
    assert told("in_it", "shop-1.0", **{"api/shop-1.0/lib/python3.12/site-packages/api-1.0.dist-info/METADATA": "Name: api\nVersion: 1.0\n"}) == behind


@pytest.mark.parametrize("asking, asks", [
    ("requirements.in", "django>=1\nsetuptools\n"), ("pyproject.toml", '[project]\nname = "api"\ndependencies = ["django>=1", "setuptools"]\n')])
def test_a_list_without_what_pip_compile_does_not_state_a_version_of_is_that_of_the_project(tmp_path, asking, asks):
    pinned = (f"# This file is autogenerated by pip-compile\ndjango==1.0.0\n    # via -r {asking}\n\n"
              "# The following packages are considered to be unsafe in a requirements file:\n# setuptools\n")
    result = scanned(tmp_path, {asking: asks, "requirements.txt": pinned})
    assert (left_out(result), missing(result)) == ({}, {"Python": {asking: {"setuptools": "*"}}})
    # It makes up for nothing else, and nothing makes up for it alone.
    assert left_out(scanned(tmp_path / "more", {asking: asks.replace("django>=1", "flask"), "requirements.txt": pinned})) == {"Python": [asking]}
    assert left_out(scanned(tmp_path / "alone", {"pyproject.toml": '[project]\nname = "api"\ndependencies = ["setuptools"]\n'})) == {"Python": ["pyproject.toml"]}


OVERRIDES = [
    '[tool.uv]\noverride-dependencies = ["Django==2.0"]\n', '[tool.uv]\noverride-dependencies = ["six", "django>=2", "django>=1.9; python_version < \'3.9\'"]\n',
    '[tool.pdm.resolution.overrides]\nDjango = "2.0"\n', '[tool.pdm.resolution.overrides]\ndjango = ">=2"\n']


@pytest.mark.parametrize("overrides, accepted", [*((stated, True) for stated in OVERRIDES), ("", False),
    ('[tool.uv]\noverride-dependencies = ["django==3.0"]\n', False), ('[tool.pdm.resolution.overrides]\nsix = "2.0"\n', False)])
def test_a_version_that_a_project_sets_for_a_package_is_the_one_it_asks_for(tmp_path, overrides, accepted):
    files = {"pyproject.toml": f'[project]\nname = "api"\ndependencies = ["django<2"]\n{overrides}',
             ".venv/lib/python3.12/site-packages/django-2.0.dist-info/METADATA": "Name: django\nVersion: 2.0\n"}
    result = scanned(tmp_path, files)
    assert (left_out(result), list(missing(result))) == ({}, [] if accepted else ["Python"])


def test_a_package_that_a_project_does_not_let_in_is_not_missing(tmp_path):
    """The way to be rid of one with uv is to ask for it on a system that does not exist."""
    files = {"pyproject.toml": '[project]\nname = "api"\ndependencies = ["django", "six"]\n'
                               '[tool.uv]\noverride-dependencies = ["six; sys_platform == \'never\'"]\n',
             ".venv/lib/python3.12/site-packages/django-2.0.dist-info/METADATA": "Name: django\nVersion: 2.0\n"}
    result = scanned(tmp_path, files)
    assert (left_out(result), missing(result)) == ({}, {})


def test_two_environments_are_not_one_that_has_what_is_in_either(tmp_path):
    asks = '[project]\nname = "x"\ndependencies = ["django", "six"]\n'

    def left(name, *installed, at="api/pyproject.toml"):
        files = {f"{place}/{package}-1.0.dist-info/METADATA": f"Name: {package}\nVersion: 1.0\n" for place, package in installed}
        return left_out(scanned(tmp_path / name, {at: asks, **files}))
    one, other = "web/lib/python3.12/site-packages", "job/lib/python3.12/site-packages"
    assert left("a", (one, "django"), (other, "six")) == {"Python": ["api/pyproject.toml"]}
    assert left("b", (one, "django"), (other, "six"), at="pyproject.toml") == {"Python": ["pyproject.toml"]}
    assert left("c", (one, "django"), (other, "django"), (other, "six")) == left("d", (one, "django"), (one.replace("lib", "lib64"), "six")) == {}
    assert left("g", (one, "django"), ("site-packages", "six")) == {"Python": ["api/pyproject.toml"]}      # installed with --target
    # One that sees the packages of the system.
    system = "usr/lib/python3/dist-packages"
    assert left("e", (one, "django"), (system, "six")) == left("f", (system, "django"), ("usr/local/lib/python3.12/site-packages", "six")) == {}


def test_a_lock_file_that_could_not_be_read_is_not_said_to_lack_what_is_asked_for(tmp_path):
    result = scanned(tmp_path, {"environment.yml": "dependencies:\n- django\n", "poetry.lock": "[[package\n"})
    assert left_out(result) == {} and result["summary"]["incomplete"] == {"lockfiles_not_read": 1}


def test_what_does_not_tell_what_it_asks_for_is_covered_where_the_project_itself_is(tmp_path):
    """In an environment with the project in it, or by a lock file that says where the project is."""
    environment = "{}lib/python3.12/site-packages/{}-1.0.dist-info/METADATA"
    files = {"a/api/pyproject.toml": DYNAMIC, environment.format("a/venv/", "api"): "Name: api\nVersion: 1.0\n",
             environment.format("a/venv/", "six"): "Name: six\nVersion: 1.0\n",
             "b/api/pyproject.toml": DYNAMIC, environment.format("b/venv/", "six"): "Name: six\nVersion: 1.0\n",
             "c/uv.lock": '[[package]]\nname = "x"\nversion = "1"\nsource = { editable = "api" }\n', "c/api/pyproject.toml": DYNAMIC, "c/web/setup.py": SETUP,
             "d/app/poetry.lock": '[[package]]\nname = "api"\nversion = "1"\n[package.source]\ntype = "directory"\nurl = "../api"\n[metadata]\nlock-version = "2.0"\n', "d/api/setup.py": SETUP,
             "e/pdm.lock": '[[package]]\nname = "api"\nversion = "1"\npath = "./api"\neditable = true\n', "e/api/setup.py": SETUP}
    assert left_out(scanned(tmp_path, files)) == {"Python": ["b/api/pyproject.toml", "c/web/setup.py"]}


def test_a_setup_py_is_read_and_not_run(tmp_path):
    ran = tmp_path / "ran"
    files = {"a/setup.py": f"open({str(ran)!r}, 'w')\nREQUIRES = ['django']\nsys.x, y = 1, 2\nfrom setuptools import setup\nsetup(install_requires=REQUIRES)\n",
             "a/requirements.txt": "django==1.0.0\n", "b/setup.py": "print 'an old one'\n", "c/setup.py": "(" * 5000,
             "d/setup.py": "\0", "e/setup.py": "from distutils.core import setup\nsetup(name='e')\n"}
    assert left_out(scanned(tmp_path, files)) == {"Python": ["b/setup.py", "c/setup.py", "d/setup.py"]}
    assert not ran.exists()


def test_a_module_that_is_only_called_setup_is_no_project(tmp_path):
    files = {"python3.9/test/libregrtest/setup.py": "import sys\n\ndef setup_process():\n    sys.flags\n",
             "app/setup.py": "def setup(app):\n    app.ready = True\n",
             "own/setup.py": "from setuptools import setup as install\ninstall(install_requires=['django'])\n"}
    assert left_out(scanned(tmp_path, files)) == {"Python": ["own/setup.py"]}


@pytest.mark.parametrize("name", ["requirement.txt", "reqs.txt", "reqs/prod.txt", "dev-reqs.txt", "requirement-prod.txt"])
def test_requirements_under_a_shorter_name_are_read(tmp_path, name):
    result = scanned(tmp_path, {f"api/{name}": "# pinned\ndjango==1.0.0  # why\nsix>=1 ; python_version < '4'\n"})
    assert [item["purl"] for item in result["components"]] == ["pkg:pypi/django@1.0.0"]
    # A text about what is asked of a project is under such a name as well.
    prose = {f"doc/{name}": "# Requirements\n\nPython 3.8\nThe system shall start.\n"}
    result = scanned(tmp_path / "prose", prose)
    assert (result["components"], result["unpinned_requirements"], result["outside_registry"]) == ([], [], [])


def test_a_line_that_is_no_requirement_does_not_hide_a_file_with_the_usual_name(tmp_path):
    result = scanned(tmp_path, {"reqs/requirements-prod.txt": "django==1.0.0\nask the team before changing this\n"})
    assert [item["purl"] for item in result["components"]] == ["pkg:pypi/django@1.0.0"]


@pytest.mark.parametrize("name", ["requirements/prod/base.txt", "requirements/images/api/py312.txt", "reqs/prod/base.txt",
                                  "Requirements/Prod/Base.txt"])
def test_requirements_in_a_folder_of_the_folder_for_them_are_read(tmp_path, name):
    files = {f"api/{name}": "-c ../constraints.txt\ndjango==1.0.0 \\\n    --hash=sha256:00\n    # via -r base.in\nsix\n", "api/setup.py": SETUP}
    result = scanned(tmp_path, files)
    assert [item["purl"] for item in result["components"]] == ["pkg:pypi/django@1.0.0"]
    assert (left_out(result), result["unpinned_requirements"][0]["requirements"]) == ({}, ["six"])


@pytest.mark.parametrize("files", [
    {"system/ubuntu/apt-packages.txt": "pkg-config\ngfortran\nlibxml2-dev\n", "system/ubuntu/apt-repos.txt": "ppa:example/node.js\n"},
    {"srs/login.txt": "The user shall log in.\n", "srs/names.in": "The user shall log in.\n"}, {"apk/base.txt": "curl\nopenssl>=3\n"},
    {"brew/tools.in": "curl\n"}])
def test_other_texts_in_a_folder_of_the_folder_for_requirements_are_none(tmp_path, files):
    result = scanned(tmp_path, {f"api/requirements/{at}": text for at, text in files.items()})
    assert (result["components"], result["unpinned_requirements"], result["outside_registry"], left_out(result)) == ([], [], [], {})


def test_what_is_only_asked_for_in_a_folder_of_the_folder_for_requirements_is_named(tmp_path):
    result = scanned(tmp_path, {"api/requirements/prod/base.in": "-c ../constraints.txt\ndjango\n", "api/requirements/dev/tools.txt": "black\nflake8\n",
                                "api/requirements/test/base.in": "pytest\n", "api/requirements/test/base.txt": "pytest==8.0.0\n"})
    assert left_out(result) == {"Python": ["api/requirements/prod/base.in"]}
    assert result["unpinned_requirements"] == [{"file": "app/api/requirements/dev/tools.txt", "requirements": ["black", "flake8"]}]


@pytest.mark.parametrize("name", ["reqs.txt", "requirements/prod/base.txt"])
def test_a_line_that_is_no_requirement_does_not_hide_the_versions_beside_it(tmp_path, name):
    result = scanned(tmp_path, {name: "django==1.0.0\nask the team before changing this\n"})
    assert [item["purl"] for item in result["components"]] == ["pkg:pypi/django@1.0.0"]


@pytest.mark.parametrize("given, files, purl", [
    ("node_modules", {"node_modules/axios/package.json": '{"name": "axios", "version": "1.0.0"}'}, "pkg:npm/axios@1.0.0"),
    ("requirements", {"requirements/base.txt": "django==1.0.0\n"}, "pkg:pypi/django@1.0.0"),
    ("site-packages", {"site-packages/django-1.0.0.dist-info/METADATA": "Name: django\nVersion: 1.0.0\n",
                       "site-packages/django/setup.py": SETUP}, "pkg:pypi/django@1.0.0"),
    ("requirements/base.txt", {"requirements/base.txt": "django==1.0.0\n"}, "pkg:pypi/django@1.0.0"),
    ("prod.txt", {"prod.txt": "django==1.0.0\n"}, "pkg:pypi/django@1.0.0")])
def test_the_name_of_an_input_itself_tells_what_it_is(tmp_path, given, files, purl):
    """A folder of installed packages, or of requirements, is one when it is not given with what it is in."""
    result = scanned_apart(tmp_path, [given], {**files, "beside.txt": "six==1.0.0\n", "other/package.json": ASKS_FOR_TWO["package.json"]})
    assert [item["purl"] for item in result["components"]] == [purl]
    assert [at for item in result["components"] for at in item["locations"]] == [
        at.removeprefix("requirements/") if given.endswith("base.txt") else at for at in files if "setup.py" not in at]
    assert (result["not_covered"], [told for told in result["warnings"] if "identify" in told]) == ({}, [])


def test_an_input_with_nothing_to_identify_is_named_among_others(tmp_path):
    files = {"api/requirements.txt": "six==1.0.0\n", "web/index.html": "<html></html>\n", "notes.txt": "Read this first.\n",
             "asks/package.json": ASKS_FOR_TWO["package.json"], "cut/lib.jar": "PK"}
    result = scanned_apart(tmp_path, ["api", "web", "notes.txt", "asks", "cut"], files)
    assert [told for told in result["warnings"] if "identify" in told] == [
        "nothing to identify in 2 of the inputs (web, notes.txt): they hold no jar, npm or Python lockfile, installed npm or Python "
        "package or JavaScript file that binwitness reads"]
    result = scanned_apart(tmp_path / "one", ["api", "web"], files)
    assert [told for told in result["warnings"] if "identify" in told] == [
        "nothing to identify in one of the inputs (web): it holds no jar, npm or Python lockfile, installed npm or Python "
        "package or JavaScript file that binwitness reads"]


def test_what_a_net_or_cpp_project_asks_for_is_named(tmp_path):
    files = {"src/Shop.csproj": "<Project/>", "src/Shop.Core.fsproj": "<Project/>", "bin/Shop.deps.json": "{}", "native/vcpkg.json": "{}",
             "native/conanfile.txt": "[requires]\n"}
    assert left_out(scanned(tmp_path, files)) == {
        ".NET": ["bin/Shop.deps.json", "src/Shop.Core.fsproj", "src/Shop.csproj"], "C/C++": ["native/conanfile.txt", "native/vcpkg.json"]}


# ---- projects that ask for more than there is ----

def npm_lock(*names, root=None, more=None):
    """A package-lock.json with these packages, each at 1.0.0."""
    return {"name": "web", "lockfileVersion": 3, "packages": {
        "": {"dependencies": dict.fromkeys(names, "^1.0.0"), **(root or {})}, **(more or {}),
        **{f"node_modules/{name}": {"version": "1.0.0", "resolved": f"https://registry.npmjs.org/{name}/-/x-1.0.0.tgz"} for name in names}}}


def there(name, version="1.0.0", **more):
    return {f"node_modules/{name}/package.json": {"name": name, "version": version, **more}}


def with_folders(*folders, version="1.2.0", at="package-lock.json"):
    """What npm writes for a project that asks for ``file:`` folders, whose packages it puts beside its own."""
    return {"package.json": {"name": "root", "dependencies": {posixpath.basename(folder): f"file:{folder}" for folder in folders}}, at: {
        "name": "root", "lockfileVersion": 3, "packages": {
            "": {"name": "root", "dependencies": {posixpath.basename(folder): f"file:{folder}" for folder in folders}},
            **{f"node_modules/{posixpath.basename(folder)}": {"resolved": folder, "link": True} for folder in folders},
            **{folder: {"dependencies": {"axios": "^1.2.0"}} for folder in folders},
            "node_modules/axios": {"version": version, "resolved": f"https://registry.npmjs.org/axios/-/axios-{version}.tgz"}}}}


ASKS_ANEW = {"name": "a", "dependencies": {"axios": "^1.2.0"}}


@pytest.mark.parametrize("files, elsewhere, taken, lacks", [
    # Its own lock file is from before, and npm installs what the one above says.
    (with_folders("packages/a") | {"packages/a/package.json": ASKS_ANEW, "packages/a/package-lock.json": npm_lock("axios")}, [], [], []),
    (with_folders("packages/a", version="1.1.0") | {"packages/a/package.json": ASKS_ANEW, "packages/a/package-lock.json": npm_lock("axios")}, [], [], ["packages/a/package.json"]),
    (with_folders("packages/a") | {"packages/a/package.json": ASKS_ANEW}, ["packages/a/package.json"], [], []),
    # As npm 6 wrote it.
    ({"package.json": {"name": "root", "dependencies": {"a": "file:packages/a"}}, "package-lock.json": {"name": "root", "lockfileVersion": 1, "requires": True, "dependencies": {
        "a": {"version": "file:packages/a", "requires": {"axios": "^1.2.0"}, "dependencies": {
            "axios": {"version": "1.2.0", "resolved": "https://registry.npmjs.org/axios/-/axios-1.2.0.tgz"}}}}},
      "packages/a/package.json": ASKS_ANEW, "packages/a/package-lock.json": npm_lock("axios")}, [], [], []),
    # It does not name this one.
    (with_folders("packages/b") | {"packages/b/package.json": {"name": "b"}, "packages/a/package.json": ASKS_ANEW, "packages/a/package-lock.json": npm_lock("axios")}, [], [], ["packages/a/package.json"]),
    (with_folders("packages/b") | {"packages/b/package.json": {"name": "b"}, "packages/a/package.json": ASKS_ANEW}, ["packages/a/package.json"], ["packages/a/package.json"], []),
    # npm does not install what a folder outside of the project asks for.
    ({f"job/{at}": what for at, what in with_folders("../a").items()} | {"a/package.json": ASKS_ANEW, "a/package-lock.json": npm_lock("axios")}, [], [], ["a/package.json"]),
    # Installed, with npm's own note of it.
    ({at: what for at, what in with_folders("packages/a", at="node_modules/.package-lock.json").items()} | there("axios", "1.2.0")
     | {"packages/a/package.json": ASKS_ANEW}, ["packages/a/package.json"], [], [])])
def test_a_package_lock_file_covers_the_folders_that_it_links_to(tmp_path, files, elsewhere, taken, lacks):
    result = scanned(tmp_path, files)
    assert [at.removeprefix("app/") for at in result["covered_from_elsewhere"].get("npm", ())] == elsewhere
    assert taken_for_covered(result) == ({"npm": taken} if taken else {})
    assert list(missing(result).get("npm", {})) == lacks


ASKS_FOR_TWO = {"package.json": {"name": "web", "dependencies": {"axios": "^1.0.0", "left-pad": "~1.3.0"}}}
YARN_1 = '# yarn lockfile v1\n\n\naxios@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/axios/-/axios-1.0.0.tgz#a"\n'
YARN_4 = ('__metadata:\n  version: 8\n  cacheKey: 10\n\n"axios@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "axios@npm:1.0.0"\n'
          '  checksum: 10/aa\n  languageName: node\n  linkType: hard\n\n"web@workspace:.":\n  version: 0.0.0-use.local\n'
          '  resolution: "web@workspace:."\n  dependencies:\n    axios: "npm:^1.0.0"\n  languageName: unknown\n  linkType: soft\n')
PNPM_9 = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      axios:\n        specifier: ^1.0.0\n        version: 1.0.0\n\n"
          "packages:\n\n  axios@1.0.0:\n    resolution: {integrity: sha512-a}\n\nsnapshots:\n\n  axios@1.0.0: {}\n")
PNPM_9_OLD_PAD = (PNPM_9 + "\n  left-pad@1.0.0: {}\n").replace("\nsnapshots:", "\n  left-pad@1.0.0:\n    resolution: {integrity: sha512-b}\n\nsnapshots:").replace(
    "\n\npackages:", "\n      left-pad:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:")
PNPM_5 = ("lockfileVersion: 5.4\n\nspecifiers:\n  axios: ^1.0.0\n\ndependencies:\n  axios: 1.0.0\n\npackages:\n\n  /axios/1.0.0:\n"
          "    resolution: {integrity: sha512-a}\n    dev: false\n")
UV = ('version = 1\n\n[[package]]\nname = "app"\nversion = "1.0"\nsource = { virtual = "." }\ndependencies = [\n    { name = "idna" },\n]\n\n'
      '[[package]]\nname = "idna"\nversion = "2.7"\nsource = { registry = "https://pypi.org/simple" }\n')
POETRY = '[[package]]\nname = "idna"\nversion = "2.7"\noptional = false\n\n[metadata]\nlock-version = "2.0"\ncontent-hash = "a"\n'
PIPENV = {"_meta": {"hash": {"sha256": "a"}, "pipfile-spec": 6}, "default": {"idna": {"version": "==2.7"}}, "develop": {}}
PDM = '[metadata]\ngroups = ["default"]\nlock_version = "4.4.1"\n\n[[package]]\nname = "idna"\nversion = "2.7"\n'
DJANGO_3 = '\n[[package]]\nname = "django"\nversion = "3.2"\nsource = { registry = "https://pypi.org/simple" }\n'
PROJECT = '[project]\nname = "app"\nversion = "1.0"\ndependencies = ["idna==2.7", "Django>=2,<3"]\n'


def missing(result):
    return {kind: {at.removeprefix("app/"): asks for at, asks in files.items()} for kind, files in result["missing_dependencies"].items()}


@pytest.mark.parametrize("files, expected", [
    # A lock file that is not in step with the project's file, which `npm ci` would refuse.
    (ASKS_FOR_TWO | {"package-lock.json": npm_lock("axios")}, {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"package-lock.json": {"name": "web", "lockfileVersion": 1, "dependencies": {"axios": {"version": "1.0.0"}}}},
     {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"yarn.lock": YARN_1}, {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"yarn.lock": YARN_4}, {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"pnpm-lock.yaml": PNPM_9}, {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"pnpm-lock.yaml": PNPM_5}, {"left-pad": "~1.3.0"}),
    # What another package can do with says nothing of whether it is there.
    (ASKS_FOR_TWO | {"package-lock.json": npm_lock("axios", more={"node_modules/pads": {
        "version": "1.0.0", "peerDependencies": {"left-pad": "*"}, "peerDependenciesMeta": {"left-pad": {"optional": True}}}})},
     {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"pnpm-lock.yaml": PNPM_9.replace("sha512-a}\n", "sha512-a}\n    peerDependencies:\n      left-pad: '*'\n"
                                                      "    peerDependenciesMeta:\n      left-pad:\n        optional: true\n")},
     {"left-pad": "~1.3.0"}),
    # An application that was put together with what it could not pack alone in node_modules.
    (ASKS_FOR_TWO | there("axios"), {"left-pad": "~1.3.0"}),
    (ASKS_FOR_TWO | {"node_modules/.package-lock.json": npm_lock("axios")}, {"left-pad": "~1.3.0"}),
    # In either is enough.
    (ASKS_FOR_TWO | {"package-lock.json": npm_lock("axios")} | there("left-pad", "1.3.0"), {}),
    (ASKS_FOR_TWO | {"package-lock.json": npm_lock("axios", more={"node_modules/left-pad": {"version": "1.3.0"}})} | there("axios"), {}),
    # In another version than it asks for by now, unless the project sets it.
    *(({"package.json": {"dependencies": {"axios": "^1.0.0", "left-pad": "~1.3.0"}, **more}, **beside}, {} if more else {"left-pad": "~1.3.0"})
      for beside in ({"package-lock.json": npm_lock("axios", "left-pad")}, {"yarn.lock": YARN_1 + YARN_1.partition("v1")[2].replace("axios", "left-pad")},
                     {"pnpm-lock.yaml": PNPM_9_OLD_PAD}, there("axios") | there("left-pad"))
      for more in ({}, {"overrides": {"left-pad": "1.0.0"}}, {"resolutions": {"left-pad": "1.0.0"}}, {"pnpm": {"overrides": {"left-pad@~1.3.0": "1.0.0"}}})),
    # Named twice, yarn takes the version it is developed with.
    *(({"package.json": {"dependencies": {"axios": "^2.0.0"}, "devDependencies": {"axios": dev}}, "yarn.lock": YARN_1}, expected)
      for dev, expected in (("1.0.0", {}), ("^3.0.0", {"axios": "^2.0.0 || ^3.0.0"}))),
    # pnpm has them in a file of its own as well, and in the lock file.
    *((ASKS_FOR_TWO | {"pnpm-lock.yaml": PNPM_9_OLD_PAD.replace("importers:", f"overrides:\n  {key}: 1.0.0\n\nimporters:")}, {}) for key in ("left-pad", "left-pad@~1.3.0", "'web>left-pad'")),
    # Not installed on every system, for development, somebody else's to bring, or a folder beside it.
    ({"package.json": {"dependencies": {"axios": "1", "fsevents": "2", "ours": "*", "here": "file:./here"},
                       "optionalDependencies": {"fsevents": "2"}, "devDependencies": {"vite": "5"}, "peerDependencies": {"react": "18"}},
      "ours/package.json": {"name": "ours"}} | there("axios"), {}),
    # Under another name, by an alias or an override, or as a folder.
    ({"package.json": {"dependencies": {"pad": "npm:left-pad@1.0.0", "axios": "^1.0.0", "local": "1.0.0"}},
      "package-lock.json": npm_lock(more={
          "node_modules/pad": {"name": "left-pad", "version": "1.0.0"}, "node_modules/axios": {"name": "@acme/axios", "version": "1.0.0"},
          "node_modules/local": {"resolved": "../local", "link": True}})}, {}),
    ({"package.json": {"dependencies": {"axios": "^1.0.0"}, "resolutions": {"axios": "npm:@acme/axios@1.0.0"}},
      "yarn.lock": YARN_1.replace("axios@^1.0.0", '"axios@npm:@acme/axios@1.0.0"')}, {}),
    ({"package.json": {"dependencies": {"axios": "^1.0.0"}},
      "pnpm-lock.yaml": PNPM_9.replace("specifier: ^1.0.0\n        version: 1.0.0", "specifier: npm:@acme/axios@1.0.0\n        version: '@acme/axios@1.0.0'")
      .replace("  axios@1.0.0", "  '@acme/axios@1.0.0'")}, {}),
    ({"package.json": {"dependencies": {"axios": "^1.0.0"}}, "node_modules/axios/package.json": {"name": "@acme/axios", "version": "1.0.0"}}, {}),
])
def test_what_a_project_asks_for_and_nothing_has_is_told(tmp_path, files, expected):
    result = scanned(tmp_path, files)
    assert left_out(result) == {}
    assert missing(result) == ({"npm": {"package.json": expected}} if expected else {})
    assert sum(any(f" {name}." in warning for name in ("left-pad", "axios")) for warning in result["warnings"]) == bool(expected)


def test_what_a_project_asks_for_whose_lock_file_cannot_be_read_is_in_the_result(tmp_path):
    """It is in the lock file, whose warning says that it is not read: nothing is missing."""
    cut = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": {"version": "1.3.0"}}})[:-9]
    files = {"package.json": {"workspaces": ["packages/*"], "dependencies": {"axios": "^1.0.0", "x": "1"}, "devDependencies": {"left-pad": "^1.3.0"}},
             "package-lock.json": cut, "node_modules/x/package.json": {"name": "x", "version": "1.0.0"},
             "packages/m/package.json": {"name": "m", "dependencies": {"qs": "^6.0.0", "x": "1"}},
             "api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["flask>=2", "idna"]\n', "api/poetry.lock": '[[package]]\nname = "fla'}
    result = scanned(tmp_path, files)
    assert (result["missing_dependencies"], result["not_covered"]) == ({}, {})
    assert result["not_covered_asks"] == {
        "Python": {"app/api/pyproject.toml": {"flask": ">=2", "idna": "*"}},
        "npm": {"app/package.json": {"axios": "^1.0.0", "left-pad": "^1.3.0"}, "app/packages/m/package.json": {"qs": "^6.0.0"}}}


@pytest.mark.parametrize("files, expected", [
    ({"pyproject.toml": PROJECT, "uv.lock": UV}, {"django": ">=2,<3"}),
    ({"pyproject.toml": PROJECT, "poetry.lock": POETRY}, {"django": ">=2,<3"}),
    ({"Pipfile": '[packages]\nidna = "==2.7"\nDjango = ">=2,<3"\n', "Pipfile.lock": PIPENV}, {"django": ">=2,<3"}),
    # Not asked for on every system, only if one wants it, or for development.
    ({"pyproject.toml": PROJECT.replace("<3", "<3; sys_platform == 'win32'") + '[project.optional-dependencies]\nmore = ["flask"]\n'
      '[dependency-groups]\ndev = ["pytest"]\n', "uv.lock": UV}, {}),
    # In another version than it asks for by now, unless the project sets it.
    *(({"pyproject.toml": PROJECT + more, "uv.lock": UV + DJANGO_3 + locked}, {} if more else {"django": ">=2,<3"}) for more, locked in (
        ("", ""), ('[tool.uv]\noverride-dependencies = ["django==3.2"]\n', '\n[manifest]\noverrides = [{ name = "django", specifier = "==3.2" }]\n'))),
    *(({"pyproject.toml": PROJECT + more, "pdm.lock": PDM + DJANGO_3.partition("source")[0]}, {} if more else {"django": ">=2,<3"}) for more in (
        "", '[tool.pdm.resolution.overrides]\nDjango = "3.2"\n')),
    ({"pyproject.toml": PROJECT.replace("<3", "<4"), "uv.lock": UV + DJANGO_3}, {}),
    # Stated beside the lock file, or a folder.
    ({"pyproject.toml": PROJECT, "uv.lock": UV, "requirements.txt": "Django==2.2\n"}, {}),
    ({"pyproject.toml": PROJECT, "uv.lock": UV + '\n[[package]]\nname = "django"\nversion = "2.2"\nsource = { editable = "../django" }\n'}, {}),
])
def test_what_a_python_project_asks_for_and_its_lock_file_does_not_have_is_told(tmp_path, files, expected):
    result = scanned(tmp_path, files)
    at = next(iter(files))
    assert left_out(result) == {}
    assert missing(result) == ({"Python": {at: expected}} if expected else {})
    assert sum(f"{at} " in warning and "django" in warning for warning in result["warnings"]) == bool(expected)


@pytest.mark.parametrize("version, expected", [("1.0.0", {"left-pad": "~1.3.0"}), ("1.3.2", {})])
@pytest.mark.parametrize("beside", [lambda name, version: {"package.json": {"name": "all", "workspaces": ["web"]},
                                                           "package-lock.json": npm_lock(more={f"node_modules/{name}": {"version": version}})},
                                    lambda name, version: {f"node_modules/{name}/package.json": {"name": name, "version": version}}])
def test_another_version_than_a_project_asks_for_is_not_what_it_lacks(tmp_path, beside, version, expected):
    files = {f"web/{at}": content for at, content in (ASKS_FOR_TWO | {"package-lock.json": npm_lock("axios")}).items()}
    assert missing(scanned(tmp_path, files | beside("left-pad", version))) == ({"npm": {"web/package.json": expected}} if expected else {})


@pytest.mark.parametrize("version, expected", [("3.2", {"django": ">=2,<3"}), ("2.2", {})])
@pytest.mark.parametrize("beside", [lambda version: {"requirements-dev.txt": f"Django=={version}\n"},
                                    lambda version: {f".venv/lib/python3.12/site-packages/Django-{version}.dist-info/METADATA": metadata("Django", version)}])
def test_another_version_than_a_python_project_asks_for_is_not_what_it_lacks(tmp_path, beside, version, expected):
    files = {"pyproject.toml": PROJECT, "uv.lock": UV, **beside(version)}
    assert missing(scanned(tmp_path, files)) == ({"Python": {"pyproject.toml": expected}} if expected else {})


@pytest.mark.parametrize("version, asked, expected", [("3.2", ">=2,<3", {"django": ">=2,<3"}), ("2.2", ">=2,<3", {}), ("3.2", "", {})])
@pytest.mark.parametrize("beside", [lambda version: {"requirements.txt": f"Django=={version}\nidna==3.7\n"},
                                    lambda version: {f".venv/lib/python3.12/site-packages/{name}-{at}.dist-info/METADATA": metadata(name, at)
                                                     for name, at in (("Django", version), ("idna", "3.7"))}])
def test_what_is_installed_or_pinned_for_a_python_project_in_another_version_than_it_asks_for_is_told(tmp_path, beside, version, asked, expected):
    """It was edited and not installed again."""
    result = scanned(tmp_path, {"web/pyproject.toml": f'[project]\nname = "web"\nversion = "1"\ndependencies = ["django{asked}", "idna"]\n',
                                **{f"web/{at}": content for at, content in beside(version).items()}})
    assert left_out(result) == {} and taken_for_covered(result) == {}
    assert missing(result) == ({"Python": {"web/pyproject.toml": expected}} if expected else {})


def test_a_member_of_a_workspace_that_the_lock_file_does_not_know_yet_is_told(tmp_path):
    result = scanned(tmp_path, {
        "package.json": {"name": "all", "workspaces": ["packages/*"]},
        "packages/a/package.json": {"name": "a", "dependencies": {"axios": "^1.0.0"}},
        "packages/b/package.json": {"name": "b", "dependencies": {"left-pad": "~1.3.0", "axios": "^1.0.0", "a": "*"}},
        "package-lock.json": npm_lock("axios", root={"workspaces": ["packages/*"]}, more={
            "packages/a": {"name": "a", "dependencies": {"axios": "^1.0.0"}}, "node_modules/a": {"resolved": "packages/a", "link": True}}),
        "py/pyproject.toml": '[project]\nname = "all"\nversion = "1"\n[tool.uv.workspace]\nmembers = ["libs/*"]\n',
        "py/libs/one/pyproject.toml": '[project]\nname = "one"\nversion = "1"\ndependencies = ["idna", "flask>1"]\n',
        "py/uv.lock": UV.replace('name = "app"', 'name = "one"').replace('virtual = "."', 'editable = "libs/one"')})
    assert left_out(result) == {}
    assert missing(result) == {"Python": {"py/libs/one/pyproject.toml": {"flask": ">1"}}, "npm": {"packages/b/package.json": {"left-pad": "~1.3.0"}}}


@pytest.mark.parametrize("root, asked, expected", [
    ({}, "^0.27.0", "^0.27.0"), ({}, ">=0.27.0", None), ({}, "latest", None),
    # The project at the top sets the version, whatever the others ask for.
    ({"overrides": {"axios": "1.6.0"}}, "^0.27.0", None), ({"overrides": {"b": {"axios@^0.27.0": "1.6.0"}}}, "^0.27.0", None),
    ({"resolutions": {"**/axios": "1.6.0"}}, "^0.27.0", None), ({"overrides": {"lodash": "1.6.0"}}, "^0.27.0", "^0.27.0"),
])
@pytest.mark.parametrize("beside", ["lock", "installed"])
def test_a_member_of_a_workspace_that_has_it_in_a_version_it_does_not_accept_is_told(tmp_path, root, asked, expected, beside):
    top = {"name": "all", "workspaces": ["packages/*"], "dependencies": {"axios": "^1.0.0"}, **root}
    result = scanned(tmp_path, {
        "package.json": top, "packages/b/package.json": {"name": "b", "dependencies": {"axios": asked}},
        **({"package-lock.json": npm_lock("axios", root=top)} if beside == "lock" else {
            "node_modules/axios/package.json": {"name": "axios", "version": "1.6.0"}})})
    # Without a lock file nothing says that there is more to come.
    assert left_out(result) == ({"npm": ["packages/b/package.json"]} if expected and beside == "installed" else {})
    assert missing(result) == ({"npm": {"packages/b/package.json": {"axios": expected}}} if expected and beside == "lock" else {})


def test_nothing_is_said_of_what_a_lock_file_that_could_not_be_read_does_not_have(tmp_path):
    cut = json.dumps(npm_lock("axios"), indent=1)[:-40]
    result = scanned(tmp_path, ASKS_FOR_TWO | {"package-lock.json": cut, "py/pyproject.toml": PROJECT, "py/uv.lock": UV + "\n[[package]]\nname = "})
    assert result["summary"]["incomplete"]["lockfiles_not_read"] == 2 and missing(result) == {}


# ---- packages in the archives they are published as ----

def tgz(files):
    return gzip.compress(make_tar({name: json.dumps(content) if isinstance(content, dict) else content for name, content in files.items()}))


def npm_archive(name, version="1.0.0", folder="package", **more):
    return tgz({f"{folder}/package.json": {"name": name, "version": version, **more}, f"{folder}/index.js": "x"})


def metadata(name, version, *requires):
    return f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n" + "".join(f"Requires-Dist: {each}\n" for each in requires)


def sdist(name, version, pack=tgz, **more):
    top = f"{name}-{version}"
    return pack({f"{top}/PKG-INFO": metadata(name, version), f"{top}/setup.py": "from setuptools import setup\nsetup()\n",
                 f"{top}/src/{name}.egg-info/PKG-INFO": metadata(name, version), **{f"{top}/{at}": content for at, content in more.items()}})


def wheel(name, version, *requires):
    return make_zip({f"{name}/__init__.py": "", f"{name}-{version}.dist-info/METADATA": metadata(name, version, *requires)})


def listed(result):
    return {(item["ecosystem"], item["name"], item["version"]): [at.removeprefix("app/") for at in item["locations"]] for item in result["components"]}


@pytest.mark.parametrize("at, data, name, version", [
    ("mirror/lodash-4.17.20.tgz", npm_archive("lodash", "4.17.20"), "lodash", "4.17.20"),
    ("mirror/@babel-core-7.0.0.tgz", npm_archive("@babel/core", "7.0.0"), "@babel/core", "7.0.0"),      # Yarn's offline mirror
    ("storage/@babel/core/core-7.0.0.tgz", npm_archive("@babel/core", "7.0.0"), "@babel/core", "7.0.0"),        # a registry's
    ("vendor/babel.tar.gz", npm_archive("@babel/core", "7.0.0"), "@babel/core", "7.0.0"),
    # Not every publisher calls the folder that.
    ("mirror/node-20.0.0.tgz", npm_archive("@types/node", "20.0.0", "node"), "@types/node", "20.0.0"),
])
def test_a_package_in_the_archive_npm_publishes_is_a_component(tmp_path, at, data, name, version):
    result = scanned(tmp_path, {at: data})
    [(package, places)] = listed(result).items()
    assert package == ("npm", name, version) and [place.partition("!/")[0] for place in places] == [at]
    assert left_out(result) == {} == missing(result)


@pytest.mark.parametrize("at, files", [
    ("shop.tgz", {"package/package.json": {"name": "shop", "version": "1.0.0", "private": True}}),
    ("shop-1.0.0.tgz", {"shop-1.0.0/package.json": {"name": "shop", "version": "1.0.0"}}),      # the sources of a project
    ("node-1.0.0.tgz", {"node/package.json": {"name": "node", "version": "1.0.0"}}),
    ("shop.zip", {"package/package.json": {"name": "shop", "version": "1.0.0"}}),
    ("shop.tgz", {"package/package.json": {"name": "shop"}}),
])
def test_a_project_in_an_archive_is_no_package_of_the_registrys(tmp_path, at, files):
    archive = make_zip({name: json.dumps(content) for name, content in files.items()}) if at.endswith(".zip") else tgz(files)
    result = scanned(tmp_path, {at: archive, "mirror/a-1.0.0.tgz": npm_archive("a")})
    assert list(listed(result)) == [("npm", "a", "1.0.0")]


def test_what_a_package_that_is_kept_in_its_archive_was_tested_with_is_no_project(tmp_path):
    # Yarn 1 keeps the archives it downloaded in its cache, which many an image is left with. resolve 1.22.2 has these.
    archive = tgz({"package/package.json": {"name": "resolve", "version": "1.22.2", "dependencies": {"is-core-module": "^2.11.0"}},
                   "package/test/resolver/multirepo/package.json": {"name": "monorepo-symlink-test", "version": "0.0.0", "dependencies": {"jquery": "^3.3.1"}},
                   "package/test/resolver/malformed_package_json/package.json": "{\n"})
    at = "usr/local/share/.cache/yarn/v6/npm-resolve-1.22.2-0ed0943d-integrity/node_modules/resolve"
    result = scanned(tmp_path, {f"{at}/package.json": {"name": "resolve", "version": "1.22.2", "dependencies": {"is-core-module": "^2.11.0"}},
                                f"{at}/.yarn-tarball.tgz": archive})
    assert list(listed(result)) == [("npm", "resolve", "1.22.2")]
    assert left_out(result) == {} == missing(result)


def test_what_a_registry_keeps_beside_a_package_is_no_project(tmp_path):
    result = scanned(tmp_path, {"storage/a/package.json": {"name": "a", "versions": {"1.0.0": {"name": "a", "version": "1.0.0"}},
                                                           "dist-tags": {"latest": "1.0.0"}, "_attachments": {}},
                                "storage/a/a-1.0.0.tgz": npm_archive("a")})
    assert list(listed(result)) == [("npm", "a", "1.0.0")]


def test_what_a_repository_packs_of_its_own_is_no_package_of_the_registrys(tmp_path):
    result = scanned(tmp_path, {"packages/ui/package.json": {"name": "@acme/ui", "version": "1.0.0"},
                                "dist/acme-ui-1.0.0.tgz": npm_archive("@acme/ui"), "dist/a-1.0.0.tgz": npm_archive("a")})
    assert list(listed(result)) == [("npm", "a", "1.0.0")]


@pytest.mark.parametrize("files, named", [
    # Side by side they are what the others ask for, in a version that is. A published package keeps what it is developed with.
    ({"m/b-1.2.0.tgz": npm_archive("b", "1.2.0")}, []),
    ({"m/b-2.0.0.tgz": npm_archive("b", "2.0.0")}, ["m/a-1.0.0.tgz!/package/package.json"]),
    ({"m/c-1.0.0.tgz": npm_archive("c")}, ["m/a-1.0.0.tgz!/package/package.json"]),
    ({"package.json": {"name": "web", "dependencies": {"a": "1.0.0", "b": "^1.1.0"}}, "m/b-1.2.0.tgz": npm_archive("b", "1.2.0")}, []),
    ({"package.json": {"name": "web", "dependencies": {"a": "2.0.0"}}, "m/b-1.2.0.tgz": npm_archive("b", "1.2.0")}, ["package.json"]),
])
def test_what_a_packed_package_asks_for_is_looked_for_among_the_others(tmp_path, files, named):
    result = scanned(tmp_path, {"m/a-1.0.0.tgz": npm_archive("a", dependencies={"b": "^1.0.0"}, devDependencies={"vite": "5"},
                                                             optionalDependencies={"fsevents": "2"}), **files})
    assert left_out(result) == ({"npm": named} if named else {})


ASKS_A = {"name": "job", "dependencies": {"a": ">=1.0.0"}}


@pytest.mark.parametrize("files, named", [
    ({"job/package.json": ASKS_A, "job/mirror/a-1.0.0.tgz": npm_archive("a")}, []),
    ({"package.json": {"name": "shop", "workspaces": ["job"]}, "job/package.json": ASKS_A, "mirror/a-1.0.0.tgz": npm_archive("a")}, []),
    # That of another project says nothing of which version this one gets.
    ({"web/package.json": {"name": "web"}, "job/package.json": ASKS_A, "web/mirror/a-1.0.0.tgz": npm_archive("a")}, ["job/package.json"]),
    ({"package.json": {"name": "shop"}, "job/package.json": ASKS_A, "mirror/a-1.0.0.tgz": npm_archive("a")}, ["job/package.json"]),
    ({"package.json": ASKS_A, "job/package.json": {"name": "web"}, "job/mirror/a-1.0.0.tgz": npm_archive("a")}, ["package.json"]),
    # Where a registry keeps them, each is in a folder of its own.
    ({"storage/b/b-1.0.0.tgz": npm_archive("b", dependencies={"a": "^1.0.0"}), "storage/a/a-1.0.0.tgz": npm_archive("a")}, []),
])
def test_the_archives_of_packages_are_for_the_project_they_are_in_the_folder_of(tmp_path, files, named):
    assert left_out(scanned(tmp_path, files)) == ({"npm": named} if named else {})


@pytest.mark.parametrize("at, data", [
    ("wheels/PyYAML-5.1.tar.gz", sdist("PyYAML", "5.1")),
    ("wheels/PyYAML-5.1.zip", sdist("PyYAML", "5.1", make_zip)),
    ("cache/a1b2c3", sdist("PyYAML", "5.1")),
])
def test_a_python_source_package_is_a_component(tmp_path, at, data):
    result = scanned(tmp_path, {at: data, "wheels/idna-2.7-py3-none-any.whl": wheel("idna", "2.7")})
    assert listed(result) == {("pypi", "idna", "2.7"): ["wheels/idna-2.7-py3-none-any.whl!/idna-2.7.dist-info/METADATA"],
                              ("pypi", "pyyaml", "5.1"): [f"{at}!/PyYAML-5.1/PKG-INFO"]}
    assert left_out(result) == {} == missing(result)


def test_an_unpacked_python_source_package_is_a_component(tmp_path):
    result = scanned(tmp_path, {
        "third_party/PyYAML-5.1/PKG-INFO": metadata("PyYAML", "5.1"), "third_party/scikit_learn-1.0/PKG-INFO": metadata("scikit-learn", "1.0"),
        # The project's own, which it was unpacked to or built in.
        "PKG-INFO": metadata("app", "1.0"), "job/PKG-INFO": metadata("job", "1.0"), "x-2.0/PKG-INFO": metadata("x", "3.0"),
        "src/app.egg-info/PKG-INFO": metadata("app", "1.0")})
    assert set(listed(result)) == {("pypi", "pyyaml", "5.1"), ("pypi", "scikit-learn", "1.0")}
    assert result["not_read"] == []


@pytest.mark.parametrize("files, expected", [
    ({}, {"requests": ">=2", "idna": "*"}),
    ({"w/requests-2.19.0-py3-none-any.whl": wheel("requests", "2.19.0"), "w/idna-2.7.tar.gz": sdist("idna", "2.7")}, {}),
    # It is there in another version than the wheel can do with.
    ({"w/requests-1.0-py3-none-any.whl": wheel("requests", "1.0"), "w/idna-2.7.tar.gz": sdist("idna", "2.7")}, {"requests": ">=2"}),
    ({"requirements.txt": "requests==1.0\nidna\n"}, {"requests": ">=2"}), ({"requirements.txt": "requests\nidna\n"}, {}),
    ({"requirements.txt": "requests==1.0\nidna\n", "w/requests-2.19.0-py3-none-any.whl": wheel("requests", "2.19.0")}, {}),
    ({"venv/lib/python3.11/site-packages/requests-1.0.dist-info/METADATA": metadata("requests", "1.0"),
      "venv/lib/python3.11/site-packages/idna-2.7.dist-info/METADATA": metadata("idna", "2.7")}, {"requests": ">=2"}),
    ({"requirements.txt": "requests==2.19.0\nidna\n"}, {}),
    ({"venv/lib/python3.11/site-packages/requests-2.19.0.dist-info/METADATA": metadata("requests", "2.19.0"),
      "venv/lib/python3.11/site-packages/idna-2.7.dist-info/METADATA": metadata("idna", "2.7")}, {}),
])
def test_what_a_wheel_cannot_do_without_and_nothing_has_is_told(tmp_path, files, expected):
    result = scanned(tmp_path, {"w/tool-1.0-py3-none-any.whl": wheel(
        "tool", "1.0", "requests (>=2)", "idna", "colorama; sys_platform == 'win32'", "flask>=1 ; extra == 'web'"), **files})
    assert left_out(result) == {}
    assert missing(result) == ({"Python": {"w/tool-1.0-py3-none-any.whl!/tool-1.0.dist-info/METADATA": expected}} if expected else {})


@pytest.mark.parametrize("folder", ["vendor", "Vendor", "deploy/vendor"])
@pytest.mark.parametrize("beside, expected", [({}, {"requests": ">=2"}), ({"requests-2.19.0-py3-none-any.whl": wheel("requests", "2.19.0")}, None)])
def test_what_the_wheels_in_a_folder_called_vendor_cannot_do_without_is_told(tmp_path, folder, beside, expected):
    """``pip download -d vendor``, as Cloud Foundry has it for a machine without a network."""
    result = scanned(tmp_path, {f"{folder}/{name}": data for name, data in {"tool-1.0-py3-none-any.whl": wheel("tool", "1.0", "requests (>=2)"), **beside}.items()})
    assert missing(result) == ({"Python": {f"{folder}/tool-1.0-py3-none-any.whl!/tool-1.0.dist-info/METADATA": expected}} if expected else {})


@pytest.mark.parametrize("folder, told", [("services/vendor", True), ("vendor/shop", True), ("vendor", True), ("tests/fixtures/shop", False),
                                          ("vendor/fixtures/shop", False)])
@pytest.mark.parametrize("beside", [{"package-lock.json": npm_lock("lodash")}, {"node_modules/lodash/package.json": {"name": "lodash", "version": "1.0.0"}}])
def test_what_an_npm_project_in_a_folder_called_vendor_has_not_all_of_is_told(tmp_path, folder, told, beside):
    """One without any packages of its own is somebody's library that was copied there."""
    project = {"package.json": {"name": "shop", "dependencies": {"lodash": "*", "minimist": "^1.2.0"}}}
    result = scanned(tmp_path, {f"{folder}/{name}": data for name, data in {**project, **beside}.items()})
    assert missing(result) == ({"npm": {f"{folder}/package.json": {"minimist": "^1.2.0"}}} if told else {})
    assert left_out(scanned(tmp_path / "bare", {f"{folder}/{name}": data for name, data in project.items()})) == {}


def test_what_the_wheels_of_tests_and_of_an_installer_ask_for_is_not_looked_for(tmp_path):
    result = scanned(tmp_path, {
        "tests/fixtures/tool-1.0-py3-none-any.whl": wheel("tool", "1.0", "requests"),
        "venv/lib/python3.11/site-packages/seed/pip-1.0-py3-none-any.whl": wheel("pip", "1.0", "requests")})
    assert missing(result) == {}


@pytest.mark.parametrize("asks, wanted", [
    ({"axios": "^1.0.0", "axios-next": "npm:axios@^2.0.0"}, "^1.0.0 || ^2.0.0"), ({"axios-old": "npm:axios@^1.0.0", "axios": "^2.0.0"}, "^1.0.0 || ^2.0.0"),
    ({"axios-old": "npm:axios@^1.0.0", "axios-next": "npm:axios"}, "^1.0.0 || latest"), ({"axios": "^1.0.0", "axios-same": "npm:axios@^1.0.0"}, "^1.0.0"),
    ({"axios": "npm:axios@^1.0.0"}, "npm:axios@^1.0.0")])
def test_a_package_that_is_asked_for_under_two_names_is_asked_for_in_either_range(tmp_path, asks, wanted):
    result = scanned(tmp_path, {"package.json": {"dependencies": asks}})
    assert result["not_covered_asks"] == {"npm": {"app/package.json": {"axios": wanted}}}


@pytest.mark.parametrize("more, named", [
    # What setuptools writes beside the package's metadata where it asks for anything.
    ({}, False), ({"src/tool.egg-info/requires.txt": "requests>=2\n\n[web]\nflask\n"}, True),
    ({"src/tool.egg-info/requires.txt": "\n[web]\nflask\n\n[:sys_platform == \"win32\"]\nidna\n"}, False)])
def test_a_source_package_whose_setup_py_works_out_what_it_asks_for_says_it_in_its_metadata(tmp_path, more, named):
    script = "from setuptools import setup\nkw = {}\nsetup(**kw)\n"
    result = scanned(tmp_path, {"w/tool-1.0.tar.gz": sdist("tool", "1.0", **{
        "setup.py": script, "src/tool.egg-info/top_level.txt": "tool\n", **more})})
    assert left_out(result) == ({"Python": ["w/tool-1.0.tar.gz!/tool-1.0/setup.py"]} if named else {})
    assert result["not_covered_asks"] == ({"Python": {"app/w/tool-1.0.tar.gz!/tool-1.0/setup.py": {"requests": ">=2", "flask": "*"}}} if named else {})
    # Without that, or in a project's own sources, nothing says so.
    for name, files in (("a", {"w/tool-1.0.tar.gz": tgz({"tool-1.0/PKG-INFO": metadata("tool", "1.0"), "tool-1.0/setup.py": script})}), ("b", {"setup.py": script})):
        assert [*left_out(scanned(tmp_path / name, files))] == ["Python"]


ASKS_FOR_REQUESTS = '[project]\nname = "job"\nversion = "1"\ndependencies = ["requests>=2.32"]\n'


@pytest.mark.parametrize("files, named, taken", [
    # The sources of somebody's package in the folder of another project say nothing of this one.
    ({"api/third/requests-2.32.1/PKG-INFO": metadata("requests", "2.32.1")}, True, False),
    ({"api/third/requests-2.32.1.tar.gz": sdist("requests", "2.32.1")}, True, False),
    ({"api/pyproject.toml": ASKS_FOR_REQUESTS.replace("job", "api"), "api/poetry.lock": POETRY, "api/deploy/wheels/requests-2.32.1-py3-none-any.whl": wheel("requests", "2.32.1")}, True, False),
    # A folder of packages beside the project or below it can be its own.
    ({"job/wheels/requests-2.32.1-py3-none-any.whl": wheel("requests", "2.32.1")}, False, True),
    ({"job/deploy/offline/requests-2.32.1.tar.gz": sdist("requests", "2.32.1")}, False, True),
    ({"wheels/requests-2.32.1-py3-none-any.whl": wheel("requests", "2.32.1")}, False, True),
    ({"wheels/requests-2.28.0-py3-none-any.whl": wheel("requests", "2.28.0")}, True, False),
    # With the project itself in it, it is.
    ({"wheels/requests-2.32.1-py3-none-any.whl": wheel("requests", "2.32.1"), "wheels/job-1-py3-none-any.whl": wheel("job", "1", "requests>=2.32")}, False, False)])
def test_packages_in_archives_are_those_of_the_projects_around_them(tmp_path, files, named, taken):
    result = scanned(tmp_path, {"job/pyproject.toml": ASKS_FOR_REQUESTS, **files})
    assert left_out(result) == ({"Python": ["job/pyproject.toml"]} if named else {})
    assert taken_for_covered(result) == ({"Python": ["job/pyproject.toml"]} if taken else {})


def test_a_folder_of_packages_does_not_say_what_a_script_asks_for(tmp_path):
    result = scanned(tmp_path, {"job/setup.py": "from setuptools import setup\nkw = {}\nsetup(**kw)\n",
                                "job/wheels/requests-2.32.1-py3-none-any.whl": wheel("requests", "2.32.1")})
    assert left_out(result) == {"Python": ["job/setup.py"]}


@pytest.mark.parametrize("version", ["2.28.0", "2.32.1"])
def test_a_source_package_is_not_what_the_lock_file_of_a_project_lacks(tmp_path, version):
    result = scanned(tmp_path, {
        "job/pyproject.toml": '[project]\nname = "job"\nversion = "1"\ndependencies = ["requests>=2.32", "idna"]\n',
        "job/poetry.lock": '[[package]]\nname = "idna"\nversion = "3.7"\n[metadata]\nlock-version = "2.0"\n',
        f"job/wheels/requests-{version}.tar.gz": sdist("requests", version, **{"pyproject.toml": f'[project]\nname = "requests"\nversion = "{version}"\n'})})
    assert missing(result) == {"Python": {"job/pyproject.toml": {"requests": ">=2.32"}}}


@pytest.mark.parametrize("beside, named", [
    ({"w/requests-2.19.0-py3-none-any.whl": wheel("requests", "2.19.0")}, []), ({}, ["w/tool-1.0.tar.gz!/tool-1.0/pyproject.toml"])])
def test_what_a_source_package_asks_for_is_looked_for_beside_it(tmp_path, beside, named):
    result = scanned(tmp_path, {"w/tool-1.0.tar.gz": sdist("tool", "1.0", **{
        "pyproject.toml": '[project]\nname = "tool"\nversion = "1.0"\ndependencies = ["requests>=2"]\n'}), **beside})
    assert ("pypi", "tool", "1.0") in listed(result)
    assert left_out(result) == ({"Python": named} if named else {})


# ---- jars of the deliverer's own that came without their libraries ----

def thin(artifact, *dependencies, group="com.acme", inside=None, parent=None):
    """The jar that `mvn package` makes: its classes and its pom.xml, no libraries."""
    stated = pom(artifact, *dependencies, parent=parent).replace("<groupId>com.acme</groupId><artifactId>" + artifact, f"<groupId>{group}</groupId><artifactId>{artifact}")
    return make_jar(group, artifact, "1", {f"META-INF/maven/{group}/{artifact}/pom.xml": stated, f"{artifact}/Main.class": b"\xca\xfe\xba\xbe", **(inside or {})})


def libraries(*names, folder="lib/"):
    return {f"{folder}{name}-1.0.jar": make_jar("org.lib", name, "1.0") for name in names}


SHOP = thin("shop", "org.lib:log", "org.lib:web", "org.lib:orm")


@pytest.mark.parametrize("files, named", [
    ({"shop-1.jar": SHOP}, ["shop-1.jar"]),
    ({"shop-1.jar": SHOP, **libraries("log", "web", "orm")}, []),
    # What is excluded on purpose, or comes with the server, is no reason to say so of the rest.
    ({"shop-1.jar": SHOP, **libraries("log", "web")}, []),
    ({"shop-1.jar": SHOP, **libraries("log")}, ["shop-1.jar"]),
    ({"shop-1.jar": SHOP, **libraries("driver")}, ["shop-1.jar"]),
    # What another application has in it is not beside the jar.
    ({"shop-1.jar": SHOP, "portal.war": make_zip(libraries("a", "b", "c", "d", folder="WEB-INF/lib/"))}, ["shop-1.jar"]),
    # Those that nothing tells the name of can be what it asks for, and not the others.
    ({"shop-1.jar": SHOP, **{f"{n}.jar": make_jar() for n in range(3)}}, []), ({"shop-1.jar": SHOP, **{f"{n}.jar": make_jar() for n in range(2)}}, ["shop-1.jar"]),
    ({"shop-1.jar": SHOP, **libraries("a", "b", "c", "d")}, ["shop-1.jar"]),
    # The build of a web application is complete: what is not in it comes with the server, as a parent can say.
    ({"shop.war": make_zip({**libraries("log", "web", folder="WEB-INF/lib/"), "WEB-INF/lib/api-1.jar": thin("api", "org.lib:servlet", parent="up")})}, []),
    ({"shop-1.jar": thin("shop", "org.lib:log", "org.lib:web", inside=libraries("log", "web", folder="BOOT-INF/lib/"))}, []),
    ({"shop-1.jar": thin("shop", "org.lib:log", inside={"META-INF/maven/org.lib/log/pom.properties": "groupId=org.lib\nartifactId=log\nversion=1.0\n"})}, []),
    # A module of the same delivery is no library, there or not.
    ({"api-1.jar": thin("api", "com.acme:core", "com.acme.more:util")}, []),
    ({"api-1.jar": thin("api", "com.acme:core"), "core-1.jar": thin("core", "org.lib:log")}, ["core-1.jar"]),
    ({"api-1.jar": thin("api", "org.lib:log@provided", "org.lib:unit@test", "org.lib:extra@optional", "org.projectlombok:lombok")}, []),
    ({"api-1.jar": thin("api", "org.springframework.boot:spring-boot-starter-web")}, ["api-1.jar"]),
    ({"api-1.jar": thin("api", "org.springframework.boot:spring-boot-starter-web"), **libraries("spring-boot")}, []),
    # An agent, or a driver, that lies beside it is not the thirty that a starter brings in.
    ({"api-1.jar": thin("api", "org.springframework.boot:spring-boot-starter-web"), **libraries("agent"), "driver.jar": make_jar()}, ["api-1.jar"]),
    *(({f"{own}-1.jar": thin(own, "org.springframework.boot:spring-boot-starter-web")}, [f"{own}-1.jar"]) for own in ("spring-boot-service", "spring-boot")),
    ({"spring-boot-1.jar": thin("spring-boot", "org.springframework.boot:spring-boot-starter-web"), **libraries("spring-boot")}, []),
    ({"api-1.jar": thin("api", *STARTERS), **libraries("spring-boot-admin-client")}, ["api-1.jar"]),
    # The project is named already.
    ({"shop/pom.xml": pom("shop", "org.lib:log"), "shop/target/shop-1.jar": thin("shop", "org.lib:log")}, ["shop/pom.xml"]),
    ({"src/shop/pom.xml": pom("shop", "org.lib:log"), "deploy/shop-1.jar": thin("shop", "org.lib:log")}, ["src/shop/pom.xml"]),
])
def test_a_jar_of_ones_own_that_came_without_its_libraries_is_named(tmp_path, files, named):
    result = scanned(tmp_path, files, "--first-party-group", "com.acme")
    assert left_out(result) == ({"Java": named} if named else {})
    assert any("without the libraries they ask for" in told for told in result["warnings"]) == bool(named)


LOG_AND_WEB = ("org.lib:log", "org.lib:web")
COMMON = thin("common", *LOG_AND_WEB)


def boot_jar(artifact, *names, **more):
    """One that Spring Boot put together of the libraries ``names``."""
    return thin(artifact, *(f"org.lib:{name}" for name in names), inside={**libraries(*names, folder="BOOT-INF/lib/"), **more})


def shade_jar(artifact, *others):
    return thin(artifact, *LOG_AND_WEB, inside={f"META-INF/maven/{group}/{name}/pom.properties": f"groupId={group}\nartifactId={name}\nversion=1.0\n"
                                                for group, name in (("org.lib", "log"), ("org.lib", "web"), *others)})


@pytest.mark.parametrize("files, named", [
    # What another service has in it is that one's.
    ({"cart/cart-1.jar": boot_jar("cart", "log", "web"), "shop/shop-1.jar": thin("shop", *LOG_AND_WEB)}, ["shop/shop-1.jar"]),
    ({"cart/cart-1.jar": shade_jar("cart"), "shop/shop-1.jar": thin("shop", *LOG_AND_WEB)}, ["shop/shop-1.jar"]),
    ({"cart.war": make_zip(libraries("log", "web", folder="WEB-INF/lib/")), "shop/shop-1.jar": thin("shop", *LOG_AND_WEB)}, ["shop/shop-1.jar"]),
    ({"cart/cart-1.jar": boot_jar("cart", "spring-boot"), "shop/shop-1.jar": thin("shop", *STARTERS)}, ["shop/shop-1.jar"]),
    ({"all.zip": make_zip({"cart-1.jar": boot_jar("cart", "log", "web"), "shop-1.jar": thin("shop", *LOG_AND_WEB)})}, ["all.zip!/shop-1.jar"]),
    # However many of those there are beside it.
    ({**{f"{name}-1.jar": boot_jar(name, f"{name}-a", f"{name}-b", "log", "web") for name in ("cart", "mail", "user")}, "shop-1.jar": thin("shop", *LOG_AND_WEB)},
     ["shop-1.jar"]),
    # A module is shipped in the application that has it, and what a build made before it put the libraries in is that application.
    ({"common/common-1.jar": COMMON, "shop/shop-1.jar": boot_jar("shop", "log", "web", **{"BOOT-INF/lib/common-1.jar": COMMON})}, []),
    ({"common/common-1.jar": COMMON, "shop.war": make_zip({**libraries("log", "web", folder="WEB-INF/lib/"), "WEB-INF/lib/common-1.jar": thin("common")})}, []),
    ({"common/common-1.jar": COMMON, "shop/shop-1.jar": shade_jar("shop", ("com.acme", "common"))}, []),
    ({"shop-1.jar": thin("shop", *LOG_AND_WEB), "shop-1-exec.jar": boot_jar("shop", "log", "web")}, []),
    # Libraries that are in no application may be for any.
    ({"cart/cart-1.jar": boot_jar("cart", "log"), "lib/libs.zip": make_zip(libraries("log", "web", folder="")), "shop/shop-1.jar": thin("shop", *LOG_AND_WEB)}, []),
])
def test_what_another_application_has_in_it_is_not_what_a_jar_came_with(tmp_path, files, named):
    result = scanned(tmp_path, files, "--first-party-group", "com.acme")
    assert left_out(result) == ({"Java": named} if named else {})


def test_what_a_thin_jar_asks_for_is_in_the_result(tmp_path):
    result = scanned(tmp_path, {"shop-1.jar": SHOP, **libraries("log")}, "--first-party-group", "com.acme")
    assert result["not_covered_asks"] == {"Java": {"app/shop-1.jar": {"orm": None, "web": None}}}


PROSE = "This project needs the following to be there first:\nPython 3 and a recent version of Node\nRun make to build all of the assets.\n"
MERGED = "<<<<<<< HEAD\nrequests 2.0\n=======\nrequests 2.1\n>>>>>>> theirs\n"


@pytest.mark.parametrize("name, text, read, broken", [
    ("requirements.txt", PROSE, False, False),
    ("requirements/readme.txt", PROSE, False, False),
    ("requirements/apt-packages.txt", "libxml2\nlibpq\n", False, False),
    ("requirements/apt/packages.txt", "libxml2\nlibpq\n", False, False),
    # No system states versions as Python does.
    ("requirements/ubuntu.txt", "requests>=2\nflask\n", True, False),
    ("requirements/ubuntu/base.txt", "requests>=2\nflask\n", True, False),
    # One that has a version in it is one, whatever is written around that.
    ("requirements.txt", PROSE + "requests==2.0\n", True, False),
    ("requirements.txt", "requests\n", True, False),
    # One that is broken is told: it is not passed over as a text.
    ("requirements.txt", MERGED, True, True)])
def test_a_text_about_what_is_required_is_no_requirements_file(tmp_path, name, text, read, broken):
    result = scanned(tmp_path, {"setup.py": "from setuptools import setup\nsetup(install_requires=read())\n", name: text})
    # What the setup.py asks for is not to be seen, so that any requirements file beside it is taken for its own.
    assert left_out(result) == ({} if read else {"Python": ["setup.py"]})
    assert result["not_read"] == ([f"app/{name}"] if broken else [])
    assert [stated["file"] for stated in result["unpinned_requirements"]] == ([f"app/{name}"] if read and "==2.0" not in text else [])


def hash_index(directory, rows):
    """The Maven Central hash index with (groupId, artifactId, version, SHA-1)."""
    with closing(sqlite3.connect(directory / "maven-hashes.db")) as connection, connection:
        connection.executescript("CREATE TABLE artifacts (id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT);"
                                 "CREATE TABLE indices (artifact_id INTEGER, version TEXT, sha1 BLOB);")
        for number, (group, artifact, version, sha1) in enumerate(rows, 1):
            connection.execute("INSERT INTO artifacts VALUES (?, ?, ?)", (number, group, artifact))
            connection.execute("INSERT INTO indices VALUES (?, ?, ?)", (number, version, bytes.fromhex(sha1)))
    day = "2026-01-01T00:00:00+00:00"
    (directory / "state.json").write_text(json.dumps({"maven-hashes": {"data_as_of": day, "synced": day, "checked": day, "records": len(rows)}}))


@pytest.mark.parametrize("version", ["1", "1.0-SNAPSHOT"])
@pytest.mark.parametrize("indexed, named", [([("org.other", "thing", "1", "ab" * 20)], True), ([("com.acme", "shop", "0.9", "ab" * 20)], False), ([], None)])
def test_a_jar_that_the_hash_index_does_not_know_is_ones_own_in_an_offline_scan(tmp_path, version, indexed, named):
    (tmp_path / "db").mkdir()
    if indexed:
        hash_index(tmp_path / "db", indexed)
    jar = make_jar("com.acme", "shop", version, {
        "META-INF/maven/com.acme/shop/pom.xml": pom("shop", "org.lib:log", "org.lib:web").replace("<version>1</version>", f"<version>{version}</version>"),
        "shop/Main.class": b"\xca\xfe\xba\xbe"})
    result = scanned(tmp_path, {f"shop-{version}.jar": jar})
    # Without an index nothing tells; what is a snapshot is on Maven Central in no case.
    expected = "SNAPSHOT" in version if named is None else named
    assert left_out(result) == ({"Java": [f"shop-{version}.jar"]} if expected else {})


@pytest.mark.parametrize("before, after, status", [
    # The jar has its libraries no longer in it, or they are no longer beside it.
    ({"shop-1.jar": thin("shop", "org.lib:log", "org.lib:web", inside=libraries("log", "web", folder="BOOT-INF/lib/"))},
     {"shop-1.jar": thin("shop", "org.lib:log", "org.lib:web")}, "unconfirmed"),
    ({"shop-1.jar": thin("shop", "org.lib:log", "org.lib:web"), **libraries("log", "web")}, {"shop-1.jar": thin("shop", "org.lib:log", "org.lib:web")}, "unconfirmed"),
    # It does without the one.
    ({"shop-1.jar": thin("shop", "org.lib:log", "org.lib:web", inside=libraries("log", "web", folder="BOOT-INF/lib/"))},
     {"shop-1.jar": thin("shop", "org.lib:web", inside=libraries("web", folder="BOOT-INF/lib/"))}, "fixed")])
def test_what_was_in_a_jar_that_came_without_its_libraries_is_not_called_fixed(tmp_path, before, after, status):
    (tmp_path / "old").mkdir(), (tmp_path / "new").mkdir()
    old, new = (scanned(tmp_path / name, files, "--first-party-group", "com.acme") for name, files in (("old", before), ("new", after)))
    for result in (old, new):
        result["options"].update(offline=False, vulnerabilities=True)
        for component in result["components"]:
            component["vulnerabilities_checked"] = True
    log, = (component["purl"] for component in old["components"] if component["name"] == "org.lib:log")
    old["vulnerabilities"] = {"CVE-1": {"id": "CVE-1", "aliases": [], "osv_ids": ["CVE-1"], "severity": "HIGH", "summary": "", "malicious": False,
                                        "published": "2026-01-01T00:00:00Z", "kev_date_added": None, "dev_only": False, "affects": {log: {"fixed": []}}}}
    assert [finding["status"] for finding in compare_results(old, new)["findings"]] == [status]


TWO_LOCKED = "\n".join('[[package]]\nname = "{}"\nversion = "{}"' .format(*each) for each in (("requests", "2.28.0"), ("idna", "3.7"))) + '\n[metadata]\nlock-version = "2.0"\n'


@pytest.mark.parametrize("stated, gone", [
    # What only an extra or a group asks for in any version is not all that the project asks for.
    ('dependencies = ["requests>=2.32"]\n[project.optional-dependencies]\ndev = ["requests", "idna"]\n', {"requests": ">=2.32"}),
    ('dependencies = ["requests>=2.32"]\n[dependency-groups]\ndev = ["requests[socks]"]\n', {"requests": ">=2.32"}),
    ('dependencies = ["requests>=2"]\n[dependency-groups]\ndev = ["requests>=2.32"]\n', {}),
    ('dependencies = ["requests>=2.32; python_version >= \'3.14\'", "requests>=2.20; python_version < \'3.14\'"]\n', {}),
    ('dependencies = ["requests>=2.32; python_version >= \'3.14\'", "requests>=2.30; python_version < \'3.14\'"]\n', {"requests": ">=2.32 || >=2.30"})])
def test_the_versions_that_a_python_project_cannot_do_without_are_those_of_its_dependencies(tmp_path, stated, gone):
    result = scanned(tmp_path, {"pyproject.toml": f'[project]\nname = "job"\nversion = "1"\n{stated}', "poetry.lock": TWO_LOCKED})
    assert missing(result) == ({"Python": {"pyproject.toml": gone}} if gone else {})


OF_SOME_SYSTEMS = ["colorama>=0.4; sys_platform == 'win32'", "tomli ; python_version < '3.11'"]


@pytest.mark.parametrize("file, text", [
    ("requirements.in", "\n".join(["requests", *OF_SOME_SYSTEMS])),
    ("setup.cfg", "[metadata]\nname = job\n[options]\ninstall_requires =\n    " + "\n    ".join(["requests", *OF_SOME_SYSTEMS]) + "\n"),
    ("setup.py", f"from setuptools import setup\nsetup(name='job', install_requires={['requests', *OF_SOME_SYSTEMS]!r})\n"),
    ("setup.py", f"from setuptools import setup\nNEEDS = ['requests']\nNEEDS += {OF_SOME_SYSTEMS!r}\nsetup(name='job', install_requires=NEEDS)\n"),
    # Either of the two, so that nothing tells which one is missing.
    ("pyproject.toml", '[project]\nname = "job"\nversion = "1"\ndependencies = ["requests; sys_platform != \'win32\'", "winrequests; sys_platform == \'win32\'"]\n')])
@pytest.mark.parametrize("there", [{"requirements.txt": "requests==2.28.0\nidna==3.7\n"}, {"poetry.lock": TWO_LOCKED}, {
    ".venv/lib/python3.12/site-packages/requests-2.28.0.dist-info/METADATA": metadata("requests", "2.28.0")}])
def test_what_only_some_systems_get_is_not_looked_for(tmp_path, file, text, there):
    result = scanned(tmp_path / "a", {file: text, **there})
    assert (left_out(result), missing(result)) == ({}, {})
    assert left_out(scanned(tmp_path / "b", {file: text})) == {"Python": [file]}


@pytest.mark.parametrize("sets, gone", [
    # What a package among those it asks for gets is not what it gets itself.
    ({"overrides": {"express": {"qs": "6.11.0"}}}, True), ({"overrides": {"express@^4": {".": "4.18.2", "qs": "6.11.0"}}}, True),
    ({"resolutions": {"express/qs": "6.11.0"}}, True), ({"resolutions": {"express/**/qs": "6.11.0"}}, True),
    ({"pnpm": {"overrides": {"express>qs": "6.11.0"}}}, True),
    ({"overrides": {"qs": "6.11.0"}}, False), ({"overrides": {"qs@^6": {".": "6.11.0"}}}, False), ({"resolutions": {"qs": "6.11.0"}}, False),
    ({"resolutions": {"**/qs": "6.11.0"}}, False), ({"pnpm": {"overrides": {"qs@6": "6.11.0"}}}, False),
    # Its own name.
    ({"overrides": {"shop": {"qs": "6.11.0"}}}, False), ({"resolutions": {"shop/qs": "6.11.0"}}, False), ({"pnpm": {"overrides": {"shop>qs": "6.11.0"}}}, False)])
def test_a_version_that_is_set_for_what_another_package_requires_is_not_set_for_the_project(tmp_path, sets, gone):
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/express": {"version": "4.18.2", "dependencies": {"qs": "6.11.0"}},
                                               "node_modules/express/node_modules/qs": {"version": "6.11.0"}}}
    result = scanned(tmp_path, {"package.json": {"name": "shop", "dependencies": {"express": "^4.18.2", "qs": "^6.13.0"}, **sets}, "package-lock.json": lock})
    assert missing(result) == ({"npm": {"package.json": {"qs": "^6.13.0"}}} if gone else {})


@pytest.mark.parametrize("sets, gone", [({"overrides": {"web": {"qs": "6.11.0"}}}, False), ({"resolutions": {"web/qs": "6.11.0"}}, False),
                                        ({"overrides": {"api": {"qs": "6.11.0"}}}, True)])
def test_a_version_that_is_set_for_one_project_of_a_repository_is_not_set_for_the_others(tmp_path, sets, gone):
    lock = {"lockfileVersion": 3, "packages": {"": {"workspaces": ["web"]}, "web": {"version": "1.0.0", "dependencies": {"qs": "^6.13.0"}},
                                               "node_modules/web": {"resolved": "web", "link": True}, "node_modules/qs": {"version": "6.11.0"}}}
    result = scanned(tmp_path, {"package.json": {"name": "all", "workspaces": ["web"], **sets}, "package-lock.json": lock,
                                "web/package.json": {"name": "web", "dependencies": {"qs": "^6.13.0"}}})
    assert missing(result) == ({"npm": {"web/package.json": {"qs": "^6.13.0"}}} if gone else {})


@pytest.mark.parametrize("of_the_archive, named", [({"ms": "^2.1.0"}, False), ({"ms": "^2.1.0", "left-pad": "1"}, True)])
def test_the_archive_that_was_packed_from_a_project_of_the_inputs_is_spoken_of_by_that(tmp_path, of_the_archive, named):
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/ms": {"version": "2.1.3"}}}
    result = scanned(tmp_path, {
        "src/package.json": {"name": "@acme/sdk", "version": "1.0.0", "dependencies": {"ms": "^2.1.0"}}, "src/package-lock.json": lock,
        "artifacts/acme-sdk-1.0.0.tgz": npm_archive("@acme/sdk", dependencies=of_the_archive)})
    assert left_out(result) == ({"npm": ["artifacts/acme-sdk-1.0.0.tgz!/package/package.json"]} if named else {})


@pytest.mark.parametrize("at", [".yarn/cache/ms-npm-2.1.3-81ff3cfac1-aa92de6080.zip", ".yarn/unplugged/ms-npm-2.1.3-81ff3cfac1"])
def test_the_packages_that_yarn_keeps_in_its_own_folder_are_the_projects(tmp_path, at):
    package = {"node_modules/ms/package.json": json.dumps({"name": "ms", "version": "2.1.3"})}
    there = {at: make_zip(package)} if at.endswith(".zip") else {f"{at}/{name}": text for name, text in package.items()}
    result = scanned(tmp_path / "a", {"package.json": {"name": "shop", "dependencies": {"ms": "^2.1.0"}}, **there})
    assert (left_out(result), missing(result)) == ({}, {})
    result = scanned(tmp_path / "b", {"package.json": {"name": "shop", "dependencies": {"ms": "^3.0.0"}}, **there})
    assert missing(result) == {"npm": {"package.json": {"ms": "^3.0.0"}}}


def test_a_copy_that_pnpm_installed_in_the_folder_of_a_project_is_for_what_its_lock_file_says(tmp_path):
    lock = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/web:\n    devDependencies:\n      minimist:\n        specifier: ^1.2.5\n"
            "        version: 1.2.5\n\npackages:\n\n  minimist@1.2.5:\n    resolution: {integrity: sha512-a}\n\nsnapshots:\n\n  minimist@1.2.5: {}\n")
    result = scanned(tmp_path, {
        "package.json": {"name": "all"}, "pnpm-workspace.yaml": "packages:\n  - packages/*\n", "pnpm-lock.yaml": lock,
        "packages/web/package.json": {"name": "web", "devDependencies": {"minimist": "^1.2.5"}},
        "packages/web/node_modules/minimist/package.json": {"name": "minimist", "version": "1.2.5"},
        "tool/package.json": {"name": "tool", "devDependencies": {"minimist": "^1.2.5"}}, "tool/node_modules/ms/package.json": {"name": "ms", "version": "2.0.0"}})
    assert {item["name"]: item["scope"] for item in result["components"]} == {"minimist": "dev", "ms": "unknown"}


def test_the_packages_that_yarn_keeps_in_its_own_folder_are_for_what_its_lock_file_says(tmp_path):
    lock = '__metadata:\n  version: 8\n\n"ms@npm:^2.1.0":\n  version: 2.1.3\n  resolution: "ms@npm:2.1.3"\n  languageName: node\n  linkType: hard\n'
    (item,) = scanned(tmp_path, {"package.json": {"name": "shop", "devDependencies": {"ms": "^2.1.0"}}, "yarn.lock": lock, ".yarn/cache/ms-npm-2.1.3-81ff3cfac1-aa92de6080.zip": make_zip(
        {"node_modules/ms/package.json": json.dumps({"name": "ms", "version": "2.1.3"})})})["components"]
    assert (item["scope"], len(item["locations"])) == ("dev", 2)


@pytest.mark.parametrize("venv, taken", [("shop-1.1", True), ("venv", False), ("usr", False)])
def test_an_environment_in_an_image_that_need_not_be_a_projects_is_said_to_be_taken_for_it(tmp_path, venv, taken):
    layer = {"srv/pyproject.toml": '[project]\nname = "job"\nversion = "1"\ndependencies = ["requests>=2"]\n',
             ("" if venv == "usr" else "srv/") + f"{venv}/lib/python3.11/site-packages/requests-2.28.0.dist-info/METADATA": metadata("requests", "2.28.0")}
    result = scanned(tmp_path, {"app.tar": make_image([layer])})
    assert left_out(result) == {}
    assert [*taken_for_covered(result)] == (["Python"] if taken else [])


@pytest.mark.parametrize("tool, named", [("distutils", False), ("setuptools", True)])
def test_a_setup_py_by_distutils_asks_for_nothing(tmp_path, tool, named):
    text = f"from {tool} import core\nkw = {{'name': 'job', 'version': '1'}}\ncore.setup(**kw)\n"
    assert left_out(scanned(tmp_path, {"setup.py": text})) == ({"Python": ["setup.py"]} if named else {})


def test_what_composer_installed_is_named_where_no_composer_json_tells_of_it(tmp_path):
    """Joomla, and many an application's release, leave their composer.json out."""
    def named(*files):
        here = tmp_path / str(len(list(tmp_path.iterdir())))
        here.mkdir()
        return scanned(here, dict.fromkeys(files, "{}"))["not_covered"]
    installed = "cms/libraries/vendor/composer/installed.json"
    assert named(installed, "cms/libraries/vendor/autoload.php") == {"PHP": ["app/" + installed]}
    assert named("cms/vendor/composer/installed.json", "cms/vendor/a/b/vendor/composer/installed.json",
                 "cms/plugins/x/vendor/composer/installed.json") == {
        "PHP": ["app/cms/vendor/composer/installed.json", "app/cms/plugins/x/vendor/composer/installed.json"]}
    for beside in ("cms/composer.json", "cms/composer.lock", "composer.json"):
        assert named(installed, beside) == {"PHP": ["app/" + beside]}
    assert named("cms/composer/installed.json") == {"PHP": ["app/cms/composer/installed.json"]}
    assert named("cms/node_modules/x/vendor/composer/installed.json", "cms/data/installed.json") == {}


# ---- Python packages that came without their metadata ----

SITE = "app/python/lib/python3.11/site-packages"


def bare(*names, site=SITE):
    return {f"{site}/{name}/__init__.py": "" for name in names}


def with_metadata(name, version, *files, site=SITE, **more):
    """An installed package with its folders and what its metadata says of them."""
    info = f"{site}/{name}-{version}.dist-info"
    return {**{f"{site}/{file}": "" for file in files}, f"{info}/METADATA": metadata(name, version),
            f"{info}/RECORD": "".join(f"{file},sha256=x,1\n" for file in files) + f"{info.rpartition('/')[2]}/RECORD,,\n", **more}


def named(result):
    return [at.removeprefix("app/") for at in result["not_covered"].get("Python", ())]


def test_python_packages_without_metadata_are_named_and_given_no_version(tmp_path, capsys):
    result = scanned(tmp_path, {**bare("requests", "numpy", "numpy/linalg", "urllib3"), **with_metadata("pip", "24.0", "pip/__init__.py", "pip/_vendor/idna/__init__.py"),
                                # Said by another name, as a library's own folder, and by the file of the older way.
                                **with_metadata("PyYAML", "6.0", "yaml/__init__.py", "_yaml/__init__.py"),
                                **bare("bs4", "dateutil"), f"{SITE}/beautifulsoup4-4.9-py3.11.egg-info/PKG-INFO": metadata("beautifulsoup4", "4.9"),
                                f"{SITE}/beautifulsoup4-4.9-py3.11.egg-info/top_level.txt": "bs4\n",
                                f"{SITE}/python_dateutil-2.8-py3.11.egg-info/PKG-INFO": metadata("python-dateutil", "2.8"),
                                f"{SITE}/python_dateutil-2.8-py3.11.egg-info/installed-files.txt": "../dateutil/__init__.py\nPKG-INFO\n",
                                # No library: what one left there, a private part of one, a folder without code, a script.
                                **bare("tests", "_distutils_hack", "pkg_resources", "foo-1.0"), f"{SITE}/numpy.libs/x.so": "", f"{SITE}/six.py": ""})
    assert named(result) == [f"{SITE}/{name}/" for name in ("numpy", "requests", "urllib3")]
    assert {item["name"] for item in result["components"]} == {"pip", "pyyaml", "beautifulsoup4", "python-dateutil"}
    said = f"3 Python packages without metadata in app/{SITE}: numpy, requests, urllib3"
    assert [text for text in result["warnings"] if text.startswith(said)]
    assert said.replace("numpy, requests, urllib3", "numpy and 2 more (") in capsys.readouterr().out
    assert not any("project files" in text or "dependency files" in text for text in result["warnings"])


def test_python_packages_that_may_be_those_of_metadata_there_are_not_named(tmp_path):
    # It does not say which folders are its, and no folder goes by its name: any may be its.
    soup = {f"{SITE}/beautifulsoup4-4.9.dist-info/METADATA": metadata("beautifulsoup4", "4.9")}
    assert named(scanned(tmp_path / "a", {**bare("bs4", "requests"), **soup})) == []
    # One that does go by its name, written another way, is no reason to leave the others out.
    crypto = {f"{SITE}/pycrypto-2.6-py3.11.egg-info": metadata("pycrypto", "2.6")}
    assert named(scanned(tmp_path / "b", {**bare("Crypto", "requests"), **crypto})) == [f"{SITE}/requests/"]
    # The compiled part of an environment is in a folder of its own.
    compiled = SITE.replace("/lib/", "/lib64/")
    grpc = with_metadata("grpcio", "1.0", "../../../lib64/python3.11/site-packages/grpc/__init__.py")
    assert named(scanned(tmp_path / "c", {**bare("grpc", "requests", site=compiled), **grpc})) == [f"{compiled}/requests/"]
    # The distribution's own, and folders that are not an environment's.
    system = bare("apt", site="usr/lib/python3/dist-packages") | bare("shop", site="srv/shop") | bare("vendored", site=f"{SITE}/pip/_vendor")
    assert named(scanned(tmp_path / "d", {**system, **with_metadata("pip", "24.0", "pip/__init__.py")})) == []


@pytest.mark.parametrize("name, pack", [("image", None), ("image.zip", make_zip), ("image.tar", lambda files: make_image([files]))])
def test_python_packages_without_metadata_are_named_in_archives_and_images(tmp_path, name, pack):
    files = {**bare("requests"), **with_metadata("pip", "24.0", "pip/__init__.py")}
    result = scanned(tmp_path, {name: pack(files)} if pack else {f"{name}/{at}": content for at, content in files.items()})
    assert [at.rpartition(SITE)[2] for at in result["not_covered"]["Python"]] == ["/requests/"]


@pytest.mark.parametrize("name, info", [("requests-2.19.0-py3-none-any.whl", "requests-2.19.0.dist-info/METADATA"),
                                        ("requests-2.19.0-py3.11.egg", "EGG-INFO/PKG-INFO")])
def test_a_wheel_or_an_egg_has_its_metadata_in_it(tmp_path, name, info):
    # With no more than its own folder at its top, and with a second one, as matplotlib has mpl_toolkits.
    listed = "requests/__init__.py,sha256=x,1\ncerts/__init__.py,sha256=x,1\n"
    files = {"requests/__init__.py": "", "certs/__init__.py": "", info: metadata("requests", "2.19.0"),
             "requests-2.19.0.dist-info/RECORD": listed}
    result = scanned(tmp_path, {name: make_zip(files)})
    assert result["not_covered"] == {} and [item["name"] for item in result["components"]] == ["requests"]
    # Without its metadata it is like any other archive: nothing in it is of an environment.
    del files[info]
    assert scanned(tmp_path / "bare", {name: make_zip(files)})["not_covered"] == {}


def test_a_package_is_not_its_own_for_the_metadata_of_what_it_brings_along(tmp_path):
    site = f"{SITE}/setuptools/_vendor"
    brought = {f"{site}/tomli/__init__.py": "", f"{site}/tomli-2.0.1.dist-info/METADATA": metadata("tomli", "2.0.1"),
               f"{site}/tomli-2.0.1.dist-info/RECORD": "tomli/__init__.py,sha256=x,1\ntomli-2.0.1.dist-info/RECORD,,\n"}
    result = scanned(tmp_path, {**bare("setuptools"), **brought, **with_metadata("pip", "24.0", "pip/__init__.py")})
    assert named(result) == [f"{SITE}/setuptools/"]


@pytest.mark.parametrize("notes", [
    {"top_level.txt": ""}, {"top_level.txt": "\n"}, {"RECORD": ""}, {"RECORD": "/opt/built/shop_tools/__init__.py,,\n"},
    {"installed-files.txt": "/opt/built/shop_tools/__init__.py\n"}, {"top_level.txt": "shop_tools/_native\n"},
    {"top_level.txt": "shop_tools\\_native\n"}, {"RECORD": "/opt/built/x.py,,\n", "top_level.txt": "shop_tools\n"}])
def test_metadata_that_does_not_say_which_folders_are_its_goes_by_its_name(tmp_path, notes):
    info = f"{SITE}/shop_tools-1.0.egg-info"
    result = scanned(tmp_path, {**bare("shop_tools", "requests"), f"{info}/PKG-INFO": metadata("shop-tools", "1.0"),
                                **{f"{info}/{name}": text for name, text in notes.items()}})
    assert named(result) == [f"{SITE}/requests/"]


@pytest.mark.parametrize("pack", [tar_of_links, image_of_links, folder_of_links])
def test_the_folder_that_a_link_makes_an_environment_has_its_own_metadata(tmp_path, pack):
    there = with_metadata("PyYAML", "6.0", "yaml/__init__.py")
    files = {at.replace(SITE, "opt/deps"): text.encode() for at, text in {**there, **bare("requests", "yaml")}.items()}
    links = {f"srv/{SITE}": posixpath.relpath("opt/deps", posixpath.dirname(f"srv/{SITE}"))}
    if pack is folder_of_links:
        folder_of_links(files, links, tmp_path / "app")
    result = scanned(tmp_path, {} if pack is folder_of_links else {"image.tar": pack(files, links)})
    assert [at.rpartition(SITE)[2] for at in result["not_covered"]["Python"]] == ["/requests/"]
    assert [item["name"] for item in result["components"]] == ["pyyaml"]


def test_a_list_of_files_whose_metadata_was_removed_is_of_no_known_package(tmp_path):
    files = {**with_metadata("requests", "2.19.0", "requests/__init__.py"), **with_metadata("pip", "24.0", "pip/__init__.py")}
    del files[f"{SITE}/requests-2.19.0.dist-info/METADATA"]
    assert named(scanned(tmp_path, files)) == [f"{SITE}/requests/"]


def test_compare_does_not_call_a_package_fixed_that_lost_its_metadata(tmp_path):
    old = {**with_metadata("requests", "2.19.0", "requests/__init__.py"), **with_metadata("pip", "24.0", "pip/__init__.py")}
    listed = advisory("PYSEC-1", "requests", ["2.19.0"])
    before = scanned_with(tmp_path / "old", old, listed)
    for number, (new, expected) in enumerate([
            ({**bare("requests"), **with_metadata("pip", "24.0", "pip/__init__.py")}, "unconfirmed"),
            (with_metadata("pip", "24.0", "pip/__init__.py"), "fixed"),
            # At another version, it is not what is bare beside it.
            ({**bare("shop"), **with_metadata("requests", "2.32.0", "requests/__init__.py")}, "fixed")]):
        compared = compare_results(before, scanned_with(tmp_path / f"new{number}", new, listed))
        assert [finding["status"] for finding in compared["findings"]] == [expected]
        assert any("a package that is gone may be one of them" in note for note in compared["notes"]) is (number != 1)
