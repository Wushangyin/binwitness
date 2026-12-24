"""Projects among the inputs whose dependencies are not in the result: named, not passed over."""
import json
import time

import pytest

from binwitness import cli
from binwitness.uncovered import java
from helpers import make_jar, make_zip
from test_pypi import offline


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


def left_out(result):
    return {kind: [at.removeprefix("app/") for at in places] for kind, places in result["not_covered"].items()}


LOCK = {"name": "web", "lockfileVersion": 3, "packages": {"": {"dependencies": {"axios": "1.0.0"}},
                                                          "node_modules/axios": {"version": "1.0.0"}}}
WEB = {"name": "web", "dependencies": {"axios": "^1.0.0"}}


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
    assert left_out(scanned(tmp_path / "2", {**files, place: packed("api", "log", "web")})) == {}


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
             "own/pom.xml": pom("own", "com.acme:none"), "broken/pom.xml": "<html>"}
    assert left_out(scanned(tmp_path, files)) == {}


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


@pytest.mark.parametrize("name, text", [
    ("pom.xml", "<project><artifactId>a</artifactId>" + "<build>" * 60_000), ("pom.xml", "<project>" + "<dependency>" * 40_000),
    ("pom.xml", "<project>" + "<!--" * 100_000), ("pom.xml", "<project>" + "<parent>" * 60_000),
    ("build.gradle", "/*" * 200_000), ("build.gradle", "constraints {" * 40_000), ("build.gradle", "'" * 400_001),
    ("build.gradle", "implementation" + "(" * 400_000), ("build.gradle", "implementation " * 30_000)])
def test_a_build_file_of_unclosed_parts_is_read_in_time(name, text):
    started = time.process_time()
    java({f"api/{name}": text.encode()}, [])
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
    assert java(files, jars) == sorted(f"s{n}/pom.xml" for n in range(1, 300, 2))
    assert time.process_time() - started < 1.5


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
    {"dependencies": {"a": "file:../a", "b": "workspace:*", "c": "link:../c", "d": "github:o/d", "e": "git+https://h/e.git"}},
    {"peerDependencies": {"react": "*"}}])
def test_a_package_json_that_takes_nothing_from_the_registry_is_not_named(tmp_path, manifest):
    assert left_out(scanned(tmp_path, {"web/package.json": json.dumps(manifest)})) == {}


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
    assert left_out(scanned(tmp_path, {"package.json": {**root, "workspaces": ["web"]}})) == {}
    assert left_out(scanned(tmp_path, {"package.json": root, "package-lock.json": LOCK})) == {}
    more = {"dependencies": {"axios": "^1.0.0", "vue": "^3.0.0"}}
    assert left_out(scanned(tmp_path, {"web/package.json": more})) == {"npm": ["web/package.json"]}
    # Nor is one nobody could read, which has a warning of its own, and a package that is not the registry's is listed.
    listed = {**LOCK, "packages": {**LOCK["packages"], "node_modules/vue": {
        "version": "3.0.0", "resolved": "git+ssh://git@example.com/vue.git#0123456789012345678901234567890123456789"}}}
    assert left_out(scanned(tmp_path, {"package-lock.json": listed})) == {}
    assert left_out(scanned(tmp_path, {"package-lock.json": "{" + " " * 3000})) == {}


def test_packages_installed_above_cover_what_is_all_there(tmp_path):
    files = {"web/package.json": {**WEB, "devDependencies": {"vite": "^5"}},
             "node_modules/axios/package.json": {"name": "axios", "version": "1.0.0"}}
    assert left_out(scanned(tmp_path, files)) == {}
    assert left_out(scanned(tmp_path, {"web/package.json": {"dependencies": {"axios": "1", "vue": "3"}}})) == {"npm": ["web/package.json"]}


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
    assert left_out(result) == {} and any("no packages could be read" in w for w in result["warnings"])


def test_the_projects_nearest_the_top_are_named_first(tmp_path):
    files = {f"{at}/package.json": {"dependencies": {"x": "1"}} for at in ("a/b/c/fixture", "a/b/other", "a/b/third", "web")}
    result = scanned(tmp_path, files)
    warning, = [w for w in result["warnings"] if "lock file" in w and "app/" in w]
    assert "(app/web/package.json, app/a/b/other/package.json, app/a/b/third/package.json and 1 more)" in warning
