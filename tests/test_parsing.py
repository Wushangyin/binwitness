import io
import json
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from binwitness import npm
from binwitness.jar import entries, jar_facts, name_hints
from binwitness.licenses import detect, expression_family, family, is_spdx_expression, spdx_id
from binwitness.versions import compare, in_range, prerelease, variant
from binwitness.vulns import cvss3_score

from helpers import make_jar, make_zip

DATA = Path(__file__).parent / "data"


def parse(filename, data):
    return npm.parse(filename, data).packages


@pytest.mark.parametrize("text", [
    "groupId: org.example\nartifactId: lib\nversion: 1.0\n", "groupId org.example\nartifactId\tlib\nversion   1.0\n",
    "groupId = org.example\r\nartifactId = lib\r\nversion = 1.0\r\n", "! made by hand\n  groupId=org.example\nartifactId=lib\nversion=1\\\n   .0\n",
    "groupId=org\\u002eexample\nartifactId=lib\nversion=1\\.0\n"])
def test_pom_properties_are_read_as_java_reads_them(text):
    """Leiningen writes ``groupId: honeysql`` in some of its jars."""
    jar = make_zip({"META-INF/maven/org.example/lib/pom.properties": text})
    assert jar_facts("lib-1.0.jar", jar).coordinate == ("org.example", "lib", "1.0")


@pytest.mark.parametrize("name", ["org.example.lib-1.0.jar", "org.example.lib-1.0-jdk11.jar"])
def test_a_file_named_with_the_groupid_as_well_is_named_after_its_coordinates(name):
    """How Quarkus and WildFly's bootable jar call the libraries they pack."""
    jar = make_zip({f"META-INF/maven/{g}/{a}/pom.properties": f"groupId={g}\nartifactId={a}\nversion={v}\n"
                    for g, a, v in [("org.example", "lib", "1.0"), ("org.shaded", "lib", "1.0"), ("org.shaded", "a-much-longer-name", "1.0")]})
    facts = jar_facts(name, jar)
    assert facts.coordinate == ("org.example", "lib", "1.0") and facts.named_by_file


def test_jar_picks_its_own_coordinates_and_lists_shaded_ones():
    data = make_jar("org.example", "app", "2.0", {
        "META-INF/maven/org.other/inner/pom.properties": "groupId=org.other\nartifactId=inner\nversion=1.1\n",
        "META-INF/maven/org.example/app/pom.xml":
            "<project><licenses><license><name>The Apache License, Version 2.0</name></license></licenses></project>",
    })
    facts = jar_facts("app-2.0.jar", data)
    assert facts.coordinate == ("org.example", "app", "2.0")
    assert facts.embedded == [("org.other", "inner", "1.1")]
    assert facts.licenses == ["Apache-2.0"] and facts.license_source == "jar: pom.xml"


def test_all_in_one_netty_lists_modules_but_a_module_jar_does_not():
    listing = "\n".join(f"{m}.version=4.1.54.Final\n{m}.buildDate=2020" for m in
                        ("netty-common", "netty-codec-http", "netty-all"))
    merged = jar_facts("netty-all-4.1.54.Final.jar", make_jar("io.netty", "netty-all", "4.1.54.Final", {
        "META-INF/io.netty.versions.properties": listing}))
    assert merged.merged == [("io.netty", "netty-codec-http", "4.1.54.Final"),
                             ("io.netty", "netty-common", "4.1.54.Final")]
    single = jar_facts("netty-common-4.1.54.Final.jar", make_jar("io.netty", "netty-common", "4.1.54.Final", {
        "META-INF/io.netty.versions.properties": "netty-common.version=4.1.54.Final\n"}))
    assert single.merged == []


def test_a_corrupt_entry_is_reported_and_the_rest_of_the_jar_still_read():
    data = bytearray(make_jar("org.example", "app", "2.0"))
    data[:4] = b"XXXX"      # local header of the first entry, the manifest; the central directory is intact
    facts = jar_facts("app-2.0.jar", bytes(data))
    assert facts.coordinate == ("org.example", "app", "2.0")
    assert len(facts.damaged) == 1 and facts.damaged[0].startswith("META-INF/MANIFEST.MF: ")


def listed_twice(jar: bytes, name: str) -> bytes:
    """The jar with ``name`` listed a second time in its central directory, over the same data."""
    start = jar.rindex(b"PK\x05\x06")
    count, size, offset = struct.unpack("<HII", jar[start + 10:start + 20])
    directory = jar[offset:offset + size]
    at = 0
    while True:
        length = 46 + sum(struct.unpack("<HHH", directory[at + 28:at + 34]))
        if directory[at + 46:at + 46 + len(name)] == name.encode():
            record = directory[at:at + length]
            break
        at += length
    end = jar[start:start + 8] + struct.pack("<HHII", count + 1, count + 1, size + len(record), offset) + jar[start + 20:]
    return jar[:offset] + directory + record + end


def test_an_entry_listed_twice_over_the_same_data_is_read_once():
    jar = listed_twice(make_jar("org.example", "app", "2.0", {"META-INF/LICENSE.txt": "Apache License\nVersion 2.0"}),
                       "META-INF/LICENSE.txt")
    assert [i.filename for i in zipfile.ZipFile(io.BytesIO(jar)).infolist()].count("META-INF/LICENSE.txt") == 2
    facts = jar_facts("app-2.0.jar", jar)
    assert facts.damaged == [] and facts.licenses
    assert [name for name in entries(facts) if name == "META-INF/LICENSE.txt"] == ["META-INF/LICENSE.txt"]
    assert zlib.decompress(facts.listing).decode().count("META-INF/LICENSE.txt") == 1


def test_gpl_version_is_read_next_to_the_gpl_title():
    text = ("Licensing Information User Manual\nThis product is licensed under the GNU General Public License, "
            "version 2, with the Universal FOSS Exception, version 1.0.\n" + "x " * 400
            + "Third-party notice: GNU GPL version 3 applies to something else.")
    assert detect(text, first_only=True) == ["GPL-2.0-with-FOSS-exception"]


def test_classpath_exception_at_the_end_of_a_long_text():
    text = "GNU General Public License version 2\n" + "terms " * 5000 + "CLASSPATH EXCEPTION"
    assert detect(text, first_only=True) == ["GPL-2.0-with-classpath-exception"]


@pytest.mark.parametrize("expression, expected", [
    ("Apache-2.0", "permissive"),
    ("EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0", "weak-copyleft"),
    ("MIT AND GPL-3.0-only", "strong-copyleft"),
    ("(MIT OR GPL-3.0-only) AND LGPL-2.1-only", "weak-copyleft"),
    ("GPL-2.0-only WITH Classpath-exception-2.0", "copyleft-with-exception"),
    ("AGPL-3.0-only", "strong-copyleft"),
    ("LicenseRef-Proprietary", "unknown"),
    ("MIT AND LicenseRef-Proprietary", "unknown"),
])
def test_spdx_expression_family(expression, expected):
    assert expression_family(expression) == expected


def test_listed_names_are_alternatives_unless_conjunctive():
    assert family(["LGPL", "Apache-2.0"]) == "permissive"
    assert family(["LGPL", "Apache-2.0"], conjunctive=True) == "weak-copyleft"


def test_package_lock_v3_marks_dev_dependencies():
    lock = {"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
        "node_modules/jest": {"version": "29.0.0", "dev": True},
        "node_modules/a/node_modules/@scope/b": {"version": "1.0.0"},
        "node_modules/linked": {"link": True},
    }}
    packages = parse("package-lock.json", json.dumps(lock).encode())
    assert [(p.name, p.version, p.scope, p.license) for p in packages] == [
        ("lodash", "4.17.20", "runtime", "MIT"), ("jest", "29.0.0", "dev", None),
        ("@scope/b", "1.0.0", "runtime", None)]


def test_package_lock_v1_nested():
    lock = {"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
        "git-dep": {"version": "github:user/repo#abc"}}}
    packages = parse("package-lock.json", json.dumps(lock).encode())
    assert [(p.name, p.version, p.scope) for p in packages] == [("a", "1.0.0", "runtime"), ("b", "2.0.0", "dev")]


def test_yarn_classic_and_berry():
    classic = b'''# yarn lockfile v1

"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.12.3"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.12.3.tgz"

lodash@^4.17.0:
  version "4.17.21"
'''
    berry = b'''__metadata:
  version: 6

"lodash@npm:^4.17.0":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"app@workspace:.":
  version: 0.0.0-use.local
'''
    assert [(p.name, p.version) for p in parse("yarn.lock", classic)] == [("@babel/core", "7.12.3"),
                                                                        ("lodash", "4.17.21")]
    assert [(p.name, p.version) for p in parse("yarn.lock", berry)] == [("lodash", "4.17.21")]


def test_a_yarn_lock_that_npm_7_and_8_brought_up_to_date():
    # npm keeps the yarn.lock it finds beside a package.json. As npm 8.19.4 writes it.
    text = b'''# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"accepts@~1.3.7":
  "integrity" "sha512-rE953YTErUDjIGLSJLf0OXT8AsdAFY8mI6ghNtJxWLNz5LqNYWCIJ8QfIZlDQI+QtmVUOGB59UrxMVdZ1Kni9Q=="
  "resolved" "https://registry.npmmirror.com/accepts/-/accepts-1.3.9.tgz"
  "version" "1.3.9"
  dependencies:
    "mime-types" "~2.1.34"

"lod@npm:lodash@4.17.20":
  "integrity" "sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA=="
  "resolved" "https://registry.npmmirror.com/lodash/-/lodash-4.17.20.tgz"
  "version" "4.17.20"

"mime-types@~2.1.34":
  "integrity" "sha512-ZDY+bPm5zTTF+YpCrAU9nK0UgICYPT0QtT1NZWFv4s++TNkcgVaT0g6+4R2uI4MjQjzysHB1zxuWL50hzaeXiw=="
  "resolved" "https://registry.npmmirror.com/mime-types/-/mime-types-2.1.35.tgz"
  "version" "2.1.35"

"web@file:/srv/shop/packages/web":
  "resolved" "file:packages/web"
  "version" "0.1.0"
  dependencies:
    "accepts" "~1.3.7"
'''
    found = npm.parse("yarn.lock", text)
    assert [(p.name, p.version) for p in found.packages] == [("accepts", "1.3.9"), ("lodash", "4.17.20"), ("mime-types", "2.1.35")]
    assert not found.problem and not found.left_out
    assert "mime-types" in npm.parse("yarn.lock", text[:text.index(b'"mime-types@')]).problem


def test_pnpm_lock_versions_5_6_and_9():
    v5 = b"lockfileVersion: 5.4\npackages:\n  /lodash/4.17.21:\n    dev: false\n  /@types/node/18.0.0_abc:\n    dev: true\n"
    v6 = b"lockfileVersion: '6.0'\npackages:\n  /lodash@4.17.21:\n    dev: false\n  /react-dom@18.2.0(react@18.2.0):\n    dev: true\n"
    v9 = b"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n  '@types/node@18.0.0':\n    resolution: {}\nsnapshots:\n  lodash@4.17.21: {}\n"
    assert [(p.name, p.version, p.scope) for p in parse("pnpm-lock.yaml", v5)] == [
        ("lodash", "4.17.21", "runtime"), ("@types/node", "18.0.0", "dev")]
    assert [(p.name, p.version, p.scope) for p in parse("pnpm-lock.yaml", v6)] == [
        ("lodash", "4.17.21", "runtime"), ("react-dom", "18.2.0", "dev")]
    assert [(p.name, p.version, p.scope) for p in parse("pnpm-lock.yaml", v9)] == [
        ("lodash", "4.17.21", "unknown"), ("@types/node", "18.0.0", "unknown")]


def test_yarn_classic_aliases_are_named_by_the_package_they_install():
    # Excerpt of a real yarn.lock: "react-15@npm:react@^15" installs react, not a package called react-15.
    packages = parse("yarn.lock", (DATA / "yarn-v1-aliases.lock").read_bytes())
    assert [(p.name, p.version) for p in packages] == [
        ("@typescript-eslint/parser", "2.34.0"), ("eslint", "7.32.0"), ("react", "15.6.2"),
        ("scheduler", "0.13.0"), ("string-width", "4.2.3")]


def test_pnpm_lockfiles_as_pnpm_writes_them_with_blank_lines():
    # Real lockfiles separate every entry with a blank line; hand-written samples without them hid a parser
    # that stopped at the first one.
    v6 = parse("pnpm-lock.yaml", (DATA / "pnpm-v6-lock.yaml").read_bytes())
    assert [(p.name, p.version, p.scope) for p in v6] == [
        ("@ampproject/remapping", "2.2.0", "dev"), ("@babel/code-frame", "7.18.6", "dev"),
        # pnpm 8 writes no "dev:" line for a package both kinds of dependency reach.
        ("@babel/compat-data", "7.21.0", "runtime")]
    v9 = parse("pnpm-lock.yaml", (DATA / "pnpm-v9-lock.yaml").read_bytes())
    assert [(p.name, p.version) for p in v9] == [("@ant-design/colors", v) for v in ("6.0.0", "7.2.1", "8.0.1")]


PNPM_9 = """\
lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      '@types/node':
        specifier: ^22.0.0
        version: 22.1.0
      app-lib:
        specifier: workspace:*
        version: link:packages/lib
      vite:
        specifier: ^5.0.0
        version: 5.4.0(@types/node@22.1.0)

  packages/lib:
    dependencies:
      renamed:
        specifier: npm:@scope/real@^1.0.0
        version: '@scope/real@1.2.3'
      plain-alias:
        specifier: npm:other@^2.0.0
        version: other@2.0.0(vue@3.5.0)
      sheet:
        specifier: https://cdn.example.com/sheet-0.20.3.tgz
        version: https://cdn.example.com/sheet-0.20.3.tgz
      vue:
        specifier: ^3.5.0
        version: 3.5.0
    optionalDependencies:
      native:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '@scope/real@1.2.3':
    resolution: {integrity: sha512-a}

  '@types/node@22.1.0':
    resolution: {integrity: sha512-b}

  esbuild@0.21.5:
    resolution: {integrity: sha512-c}

  native@1.0.0:
    resolution: {integrity: sha512-d}

  other@2.0.0:
    resolution: {integrity: sha512-e}

  postcss@8.4.0:
    resolution: {integrity: sha512-f}

  sheet-reader@1.1.0:
    resolution: {integrity: sha512-g}

  sheet@https://cdn.example.com/sheet-0.20.3.tgz:
    resolution: {tarball: https://cdn.example.com/sheet-0.20.3.tgz}
    version: 0.20.3

  vite@5.4.0:
    resolution: {integrity: sha512-h}

  vue@3.5.0:
    resolution: {integrity: sha512-i}

snapshots:

  '@scope/real@1.2.3': {}

  '@types/node@22.1.0': {}

  esbuild@0.21.5: {}

  native@1.0.0:
    optional: true

  other@2.0.0(vue@3.5.0):
    dependencies:
      vue: 3.5.0

  postcss@8.4.0: {}

  sheet-reader@1.1.0: {}

  sheet@https://cdn.example.com/sheet-0.20.3.tgz:
    dependencies:
      sheet-reader: 1.1.0

  vite@5.4.0(@types/node@22.1.0):
    dependencies:
      esbuild: 0.21.5
      postcss: 8.4.0
    optionalDependencies:
      '@types/node': 22.1.0

  vue@3.5.0:
    dependencies:
      postcss: 8.4.0
"""


def pnpm_scopes(text):
    return {p.name: p.scope for p in parse("pnpm-lock.yaml", text.encode())}


def test_pnpm_9_scopes_follow_the_importers_through_the_snapshots():
    # Version 9 writes no "dev:" line: what ships is what the importers' own dependencies lead to.
    assert pnpm_scopes(PNPM_9) == {
        "@scope/real": "runtime", "other": "runtime", "vue": "runtime", "native": "runtime", "sheet": "runtime",
        "sheet-reader": "runtime", "postcss": "runtime",    # of vite, a development dependency, and of vue
        "@types/node": "dev", "esbuild": "dev", "vite": "dev"}


def test_pnpm_9_says_dev_of_nothing_when_a_shipped_dependency_cannot_be_followed():
    # What the missing entry would lead to is not known, so no package can be said to be left out of it.
    lock = PNPM_9.replace("        version: 3.5.0\n    optional", "        version: 3.5.9\n    optional")
    assert lock != PNPM_9
    assert set(pnpm_scopes(lock).values()) == {"runtime", "unknown"} and pnpm_scopes(lock)["esbuild"] == "unknown"
    # One only a development dependency names says nothing of what ships.
    lock = PNPM_9.replace("      esbuild: 0.21.5\n", "      esbuild: 0.21.6\n")
    assert pnpm_scopes(lock)["vite"] == "dev" and pnpm_scopes(lock)["vue"] == "runtime"


def test_pnpm_9_package_no_importer_leads_to_has_no_known_scope():
    lock = PNPM_9.replace("snapshots:\n", "snapshots:\n\n  stray@1.0.0: {}\n").replace(
        "packages:\n\n", "packages:\n\n  stray@1.0.0:\n    resolution: {integrity: sha512-z}\n\n")
    assert pnpm_scopes(lock)["stray"] == "unknown"


# js-yaml, which pnpm writes with, puts a key of more than 1024 characters (one with many peers) after "? ".
LONG_PEERS = "(peer-of-many@1.0.0)" * 60


def test_pnpm_6_key_too_long_for_one_line_is_a_package_of_its_own():
    lock = f"""\
lockfileVersion: '6.0'

packages:

  /shared@1.0.0:
    resolution: {{integrity: sha512-a}}

  ? /only-dev@2.0.0{LONG_PEERS}
  : resolution: {{integrity: sha512-b}}
    dependencies:
      shared: 1.0.0
    dev: true

  /empty@1.0.0: {{}}

  /last@1.0.0:
    resolution: {{integrity: sha512-c}}
    dev: false
"""
    assert pnpm_scopes(lock) == {"shared": "runtime", "only-dev": "dev", "empty": "runtime", "last": "runtime"}


def test_pnpm_9_snapshot_with_a_key_too_long_for_one_line_is_followed():
    lock = PNPM_9.replace("        version: 3.5.0\n    optional", f"        version: 3.5.0{LONG_PEERS}\n    optional").replace(
        "  vue@3.5.0:\n    dependencies:\n", f"  ? vue@3.5.0{LONG_PEERS}\n  : dependencies:\n").replace(
        "      vue: 3.5.0\n", f"      vue: 3.5.0{LONG_PEERS}\n")
    assert lock.count(LONG_PEERS) == 3
    assert pnpm_scopes(lock) == pnpm_scopes(PNPM_9)


@pytest.mark.parametrize("written, folded", [
    ("        version: 3.5.0\n    optional", "        version:\n          3.5.0\n    optional"),
    ("  other@2.0.0(vue@3.5.0):\n    dependencies:\n      vue: 3.5.0\n",
     "  other@2.0.0(vue@3.5.0):\n    dependencies:\n      vue:\n        3.5.0\n"),
])
def test_pnpm_9_says_dev_of_nothing_when_a_shipped_dependency_cannot_be_read(written, folded):
    # Not as pnpm writes it, but YAML all the same: a tool that formats the file may.
    assert written in PNPM_9
    scopes = pnpm_scopes(PNPM_9.replace(written, folded))
    assert set(scopes.values()) == {"runtime", "unknown"} and scopes["esbuild"] == "unknown"


def test_pnpm_lock_of_two_documents_keeps_pnpm_itself_apart_from_the_project():
    # pnpm 11 and later put what they install to run themselves in a document of its own, before the project's.
    first = """\
---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies:
      policy:
        specifier: 1.0.0
        version: 1.0.0
    packageManagerDependencies:
      pnpm:
        specifier: 12.29.0
        version: 12.29.0

packages:

  policy@1.0.0:
    resolution: {integrity: sha512-p}

  pnpm@12.29.0:
    resolution: {integrity: sha512-q}

snapshots:

  policy@1.0.0: {}

  pnpm@12.29.0: {}

---
"""
    assert pnpm_scopes(first + PNPM_9) == {**pnpm_scopes(PNPM_9), "pnpm": "dev", "policy": "dev"}
    # What one document leaves unsaid takes nothing from the other.
    unsaid = PNPM_9.replace("        version: 3.5.0\n    optional", "        version: 3.5.9\n    optional")
    assert pnpm_scopes(first + unsaid) == {**pnpm_scopes(unsaid), "pnpm": "dev", "policy": "dev"}


@pytest.mark.parametrize("text, names", [
    ("The Apache Software License, Version 1.1", ["Apache-1.1"]),
    ("Eclipse Public License - v 1.0", ["EPL-1.0"]),
    ("epl-v10", ["EPL-1.0"]),
    ("GNU Lesser General Public License, version 2.1", ["LGPL-2.1"]),
    ("CDDL 1.1", ["CDDL-1.1"]),
    ("Mozilla Public License 2.0", ["MPL-2.0"]),
    ("New BSD License", ["BSD-3-Clause"]),
    ("Apache License 2.0, New BSD License", ["Apache-2.0", "BSD-3-Clause"]),
    ("BSD 2-Clause License", ["BSD-2-Clause"]),
    ("Mulan Permissive Software License\uff0cVersion 2", ["MulanPSL-2.0"]),
    ("http://license.coscl.org.cn/MulanPSL2", ["MulanPSL-2.0"]),
    ("CC0 1.0 Universal", ["CC0-1.0"]),
    ("Creative Commons Attribution-ShareAlike 4.0", ["CC-BY-SA-4.0"]),
])
def test_license_versions_are_read_next_to_the_name(text, names):
    assert detect(text) == names


@pytest.mark.parametrize("expression, expected", [
    ("CC-BY-4.0", "permissive"), ("CC-BY-3.0", "permissive"), ("CC-BY-SA-4.0", "weak-copyleft"),
    ("CC-BY-NC-4.0", "unknown"), ("CC-BY-ND-4.0", "unknown"), ("CC-BY-NC-SA-4.0", "unknown"),
    ("MIT OR CC-BY-NC-4.0", "permissive"),
])
def test_creative_commons_attribution_is_permissive_but_not_its_restricted_variants(expression, expected):
    assert expression_family(expression) == expected


def test_a_name_and_its_versioned_form_at_one_place_give_the_versioned_one():
    assert detect("Apache License, Version 2.0", first_only=True) == ["Apache-2.0"]


@pytest.mark.parametrize("name, identifier", [
    ("Apache-2.0", "Apache-2.0"), ("EDL-1.0", "BSD-3-Clause"), ("MulanPSL-2.0", "MulanPSL-2.0"),
    ("GPL-2.0-with-classpath-exception", "GPL-2.0-with-classpath-exception"), ("BSD", None), ("CDDL", None),
    ("Bouncy Castle", None),
])
def test_spdx_ids_only_for_names_that_are_one(name, identifier):
    assert spdx_id(name) == identifier


def test_name_hints_from_file_name_and_manifest_title():
    facts = jar_facts("spring-jcl-6.2.0-RC1.jar", make_jar(extra={
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Title: spring-jcl\r\n"
                                "Implementation-Version: 6.2.0-RC1\r\n\r\n"}))
    assert name_hints(facts) == ["spring-jcl"]
    renamed = jar_facts("x.jar", make_jar(extra={
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Title: Some Library 1.0\r\n\r\n"}))
    assert name_hints(renamed) == []


def test_installed_package_json():
    data = json.dumps({"name": "left-pad", "version": "1.3.0", "licenses": [{"type": "WTFPL"}]}).encode()
    assert [(p.name, p.license) for p in parse("node_modules/left-pad/package.json", data)] == [("left-pad", "WTFPL")]


@pytest.mark.parametrize("ecosystem, left, right, expected", [
    ("maven", "4.1.54.Final", "4.1.77.Final", -1),
    ("maven", "2.9.10.1", "2.9.10", 1),
    ("maven", "1.0", "1.0.0", 0),
    ("maven", "1.0-rc1", "1.0", -1),
    ("maven", "1.0-SNAPSHOT", "1.0", -1),
    ("maven", "5.2.8.RELEASE", "5.2.9", -1),
    ("maven", "3.27.0-GA", "3.27.0", 0),
    ("npm", "1.2.3-beta.1", "1.2.3", -1),
    ("npm", "10.0.0", "9.9.9", 1),
])
def test_version_order(ecosystem, left, right, expected):
    assert compare(ecosystem, left, right) == expected


def test_github_ranges():
    assert in_range("maven", "4.1.54.Final", "< 4.1.77.Final") is True
    assert in_range("maven", "2.9.10.1", ">= 2.0.0, < 2.9.10.1") is False
    assert in_range("npm", "4.17.20", ">= 4.0.0, <= 4.17.20") is True
    assert in_range("npm", "1.0.0", "= 1.0.0") is True


@pytest.mark.parametrize("vector, score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss3_base_score(vector, score):
    assert cvss3_score(vector) == score


def test_pnpm_5_keys_naming_peers_are_read_by_the_package_before_them():
    lock = (b"lockfileVersion: 5.4\npackages:\n  /styled-jsx/5.0.0_react@18.2.0:\n    dev: false\n"
            b"  /@babel/core/7.0.0_@babel+core@7.0.0:\n    dev: true\n  /ws/8.5.0_bufferutil@4.0.1+utf-8-validate@5.0.2:\n"
            b"    dev: false\n")
    assert [(p.name, p.version) for p in parse("pnpm-lock.yaml", lock)] == [
        ("styled-jsx", "5.0.0"), ("@babel/core", "7.0.0"), ("ws", "8.5.0")]


def test_package_lock_v1_aliases_are_named_by_the_package_they_install():
    lock = {"lockfileVersion": 1, "dependencies": {
        "foo": {"version": "npm:bar@1.2.3"}, "scoped": {"version": "npm:@types/node@18.0.0", "dev": True}}}
    assert [(p.name, p.version, p.scope) for p in parse("package-lock.json", json.dumps(lock).encode())] == [
        ("bar", "1.2.3", "runtime"), ("@types/node", "18.0.0", "dev")]


def test_packages_fetched_from_a_repository_are_not_taken_for_the_registrys():
    lock = {"lockfileVersion": 3, "packages": {
        "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz"},
        "node_modules/forked": {"version": "2.0.0", "resolved": "git+ssh://git@github.com/someone/forked.git#abc"}}}
    assert [p.name for p in parse("package-lock.json", json.dumps(lock).encode())] == ["kept"]
    yarn = (b'kept@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/kept/-/kept-1.0.0.tgz#abc"\n\n'
            b'"forked@github:someone/forked":\n  version "2.0.0"\n'
            b'  resolved "https://codeload.github.com/someone/forked/tar.gz/abc"\n')
    assert [p.name for p in parse("yarn.lock", yarn)] == ["kept"]


@pytest.mark.parametrize("filename, text", [
    ("package-lock.json", "[]"),
    ("package-lock.json", '"text"'),
    ("package-lock.json", '{"packages": {"node_modules/a": "1.0.0", "node_modules/b": {"name": 5, "version": "1.0.0"}}}'),
    ("package-lock.json", '{"dependencies": {"a": "1.0.0", "b": {"version": "1.0.0", "dependencies": []}}}'),
    ("package-lock.json", '{"dependencies": ["a"]}'),
    ("package-lock.json", "[" * 100000),
    ("package-lock.json", '{"dependencies": ' * 100000),
    ("package.json", '{"name": ["a"], "version": "1.0.0"}'),
    ("package.json", '{"name": {"a": 1}, "version": "1.0.0"}'),
])
def test_files_not_laid_out_as_a_package_manager_writes_them_are_read_without_failing(filename, text):
    assert [p.name for p in parse(filename, text.encode())] in ([], ["b"])


@pytest.mark.parametrize("odd", ["a\nb.txt", "a\u2028b.txt", "a\x1cb.txt", "a\rb.txt", "a b.txt"])
def test_entries_named_with_characters_that_break_lines_are_listed_whole(odd):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("x/A.class", b"\xca\xfe")
        archive.writestr(odd, b"text")
    listed = entries(jar_facts("odd.jar", buffer.getvalue()))
    assert set(listed) == {"x/A.class", odd}
    assert entries(jar_facts("empty.jar", make_jar_without_entries())) == {}


def make_jar_without_entries() -> bytes:
    buffer = io.BytesIO()
    zipfile.ZipFile(buffer, "w").close()
    return buffer.getvalue()


@pytest.mark.parametrize("text, names", [
    ("GNU General Public License v3 ; https://github.com/someone/classpath-utils/blob/master/LICENSE", ["GPL-3.0"]),
    ("GPL-3.0 ; https://example.com/cpe/license", ["GPL-3.0"]),
    ("GPLv2 with Classpath exception ; https://openjdk.org/legal/gplv2+ce.html", ["GPL-2.0-with-classpath-exception"]),
    ("GPL2 w/ CPE", ["GPL-2.0-with-classpath-exception"]),
    ("GPL v2 or GPL v3", ["GPL-2.0", "GPL-3.0"]),
    ("version 2 of the GNU General Public License", ["GPL-2.0"]),
    ("GNU General Public License (GPL), version 2. " + "The terms of the license follow. " * 12
     + "See the GPL for details.", ["GPL-2.0"]),
])
def test_a_gpl_mention_takes_its_own_version_and_no_exception_from_an_address(text, names):
    assert detect(text) == names


def test_manifest_attributes_are_read_from_the_main_section_whatever_their_case():
    from binwitness.licenses import manifest_value
    raw = (b"\xef\xbb\xbfManifest-Version: 1.0\r\nimplementation-title: Widget\r\n\r\n"
           b"Name: org/example/part/\r\nImplementation-Version: 9.9.9\r\nImplementation-Title: Part\r\n")
    assert manifest_value(raw, "Implementation-Title") == "Widget"
    assert manifest_value(raw, "Implementation-Version") == ""
    assert manifest_value(raw, "Manifest-Version") == "1.0"


@pytest.mark.parametrize("left, right, expected", [
    ("v1.2.3", "1.2.3", 0), ("v2.0", "1.5", 1), ("1.0.0-rc1", "1-rc1", 0), ("1.0.0-rc1", "1.0.0", -1),
    ("1.0-rc1", "1.0.1", -1), ("31.0-jre", "31.0.1-jre", -1), ("1.0-sp1", "1.0.1", -1), ("1.0-sp1", "1.0", 1),
    ("2.0.0.Final", "2", 0), ("1.10", "1.9", 1),
])
def test_maven_order_with_a_tag_s_v_and_padding_before_a_qualifier(left, right, expected):
    assert compare("maven", left, right) == expected and compare("maven", right, left) == -expected


# The answers of Maven's own ComparableVersion (maven-artifact 3.9.11): OSV's Maven ranges are in its order.
@pytest.mark.parametrize("left, right, expected", [
    ("2025.1-10", "2025.1.6", -1), ("2.5-21-578c781", "2.5.13", -1), ("9.0.0.M3", "9.0.0-M11", -1),
    ("1.0.0.beta3", "1.0.0-rc1", -1), ("1.0.0-beta10", "1.0.0-beta.6", -1), ("2.0_rc10", "2.0", 1),
    ("2.0_rc10", "2.0.1", -1), ("7.3.0-1", "7.3.0-ga1", 1), ("1-1", "1", 1), ("1-1", "1.1", -1),
    ("1-sp", "1-1", -1), ("1.0.Final.1", "1.0.1", -1), ("1.0.Final-1", "1.0-1", 0),
    ("1.0.0-jre", "1.0.0-android", 1), ("1.0-SNAPSHOT", "1.0-rc1", 1), ("1.0..1", "1.0.0.1", 0),
    ("1-0.1", "1.0.1", -1), ("1.0.RC2", "1.0-RC3", -1), ("1.x", "1.1", -1), ("1.0.0-alpha", "1.0.0-alpha-1", -1),
    ("1-0-1", "1-1", -1), ("1.0.0.v2020", "1.0.0", 1), ("2.0.1-xyz", "2.0.1", 1), ("2.0.1.xyz", "2.0.1-1", -1),
    ("1.0a", "1.0a1", 1), ("0.22-143-49b5a8d", "0.22.15", -1), ("12345678901234567890", "9", 1),
    ("6.0.0rc2", "6.0.0", -1), ("6.0.0rc2", "6.0.0beta9", 1), ("", "0", 0), ("1.0-m1", "1.0-milestone-1", 0),
    ("3.2.1.RELEASE", "3.2.1", 0), ("3.2.1.SEC01", "3.2.1.RELEASE", 1), ("1.0.0.Final-redhat-1", "1.0.0.Final", 1),
])
def test_versions_are_in_maven_s_own_order(left, right, expected):
    assert compare("maven", left, right) == expected and compare("maven", right, left) == -expected


# Maven 3.9 nests a qualifier before a hyphen or at the end, not one before a dot, so that 1.0.0.RC1 is before
# 1.0.0.beta.2 to it. Projects that write their versions so publish them the other way round, as Maven 3.8 has it.
@pytest.mark.parametrize("earlier, later", [
    ("1.0.0.beta.2", "1.0.0.RC1"), ("1.0.0.beta.2", "1.0.0-RC1"), ("1.0.0.alpha.1", "1.0.0.sp1"), ("1.0.0.beta.2", "1.0.0"),
    ("1.0.1.RC1", "1.0.1.redhat-00001"), ("1.0.0.beta.2", "1.0.0.beta.10"), ("1.0.0", "1.0.0.sp.1"),
    ("4.1.42.Final-redhat-00001", "4.1.43.Final"), ("4.1.42.Final", "4.1.42.Final-redhat-00001")])
def test_a_stage_with_its_number_behind_a_dot_is_in_the_order_it_is_published_in(earlier, later):
    assert compare("maven", earlier, later) == -1 and compare("maven", later, earlier) == 1
    assert compare("maven", "1.0.0-beta.2", "1.0.0.beta.2") == 0


def test_a_version_of_any_length_can_be_compared():
    for part in ("1-", "a1", "1.", "9"):
        assert compare("maven", part * 9000, "1.0") in (-1, 0, 1)
        assert compare("npm", part * 9000, "1.0.0") in (-1, 0, 1)
        assert compare("pypi", part * 9000, "1.0") in (-1, 0, 1)


@pytest.mark.parametrize("version", ["2.0_rc10", "6.0.0rc2", "1.0.0.beta3", "1.0.0_M2", "2.0.0-RC1-jre"])
def test_a_release_candidate_is_one_however_it_is_joined_to_the_version(version):
    assert prerelease("maven", version)


@pytest.mark.parametrize("version", ["2.0.0-preview", "2.0.0-pre1", "3.0.0-dev", "21-ea", "2.0-EA2", "1.0-next",
                                     "1.0-nightly", "4.0.0-canary", "2.0.0-preview.1", "1.0-M1", "1.0-SNAPSHOT"])
def test_a_preview_by_any_name_is_no_release_to_move_to(version):
    assert prerelease("maven", version) and variant("maven", version) is None


@pytest.mark.parametrize("version", ["1.0-b", "1.0-a", "1.0-m"])
def test_a_stage_in_a_letter_is_no_build_for_a_platform(version):
    assert variant("maven", version) is None


@pytest.mark.parametrize("version", ["31.1-jre", "1.2.83_noneautotype", "1.0-incubating", "5.2.8.RELEASE", "1.0-sp1",
                                     # A plugin of Jenkins's is named by its commit, whose digits read as a stage in one of three.
                                     "166.v0cc6208295b5", "720.v3f6decef43ea", "1160.vf1f01a_a_ea_b_7f"])
def test_a_build_or_a_release_by_another_name_is_a_release(version):
    assert not prerelease("maven", version)


@pytest.mark.parametrize("filename", ["commons-lang3-ext-1.0.jar", "commons-lang3-3.12.01.jar"])
def test_jar_filename_must_match_the_artifact_and_version(filename):
    facts = jar_facts(filename, make_jar("org.apache.commons", "commons-lang3", "3.12.0"))
    assert not facts.named_by_file


@pytest.mark.parametrize("version", ["2.0", "bar"])
def test_classifier_jar_prefers_the_longest_matching_artifact(version):
    data = make_jar("org.x", "foo", version, {
        "META-INF/maven/org.y/foo-bar/pom.properties": "groupId=org.y\nartifactId=foo-bar\nversion=1.0\n"})
    facts = jar_facts("foo-bar-1.0-shaded.jar", data)
    assert facts.named_by_file and facts.coordinate == ("org.y", "foo-bar", "1.0")
    assert facts.embedded == [("org.x", "foo", version)]


def test_exact_version_wins_over_a_classifier_for_the_same_artifact():
    data = make_jar("org.x", "foo", "1", {
        "META-INF/maven/org.y/foo/pom.properties": "groupId=org.y\nartifactId=foo\nversion=1-rc1\n"})
    assert jar_facts("foo-1-rc1.jar", data).coordinate == ("org.y", "foo", "1-rc1")


@pytest.mark.parametrize("marker", ["Final", "GA", "release"])
def test_internal_release_marker_is_padding(marker):
    for suffix in ("-sp1", "-1"):
        assert compare("maven", f"1.0.0.{marker}{suffix}", "1.0.0" + suffix) == 0


@pytest.mark.parametrize("letter,stage", [("a", "alpha"), ("b", "beta"), ("m", "milestone")])
def test_short_stage_needs_an_adjacent_digit(letter, stage):
    for ending in ("", ".1", "-1"):
        version = "1.0.2" + letter + ending
        assert compare("maven", version, "1.0.2") > 0 and not prerelease("maven", version)
    assert compare("maven", "1.0.2" + letter + "1", "1.0.2-" + stage + "1") == 0
    assert prerelease("maven", "1.0.2" + letter + "1")


@pytest.mark.parametrize("version", ["1160.vf1f01a_a_ea_b_7f", "2.0.12-89.v2f0a_b_c_de", "1.2-90.v5a_b_1c2d3_ef", "3.12.0-107.v0c1d2e_fa_ce"])
def test_the_commit_a_plugin_of_jenkins_s_is_named_by_is_no_build(version):
    from binwitness.versions import without_variant
    assert variant("maven", version) is None and without_variant(version) == version


@pytest.mark.parametrize("suffix", [".jre11", ".jre8", "-jdk15", ".JDK", "-java7", "-hadoop3"])
def test_runtime_variant_and_base_version(suffix):
    from binwitness.versions import without_variant
    version = "1.2" + suffix
    assert variant("maven", version) == suffix[1:].lower() and without_variant(version) == "1.2"


@pytest.mark.parametrize("text, expected", [
    ("MIT GPL-3.0", "strong-copyleft"), ("MIT, GPL-3.0", "strong-copyleft"),
    ("MIT) AND GPL-3.0", "strong-copyleft"), ("(MIT OR GPL-3.0", "strong-copyleft"),
    ("MIT OR GPL-3.0)", "strong-copyleft"), ("Apache 2.0", "permissive"),
])
def test_unparsed_license_text_uses_all_mentions(text, expected):
    assert expression_family(text) == expected


@pytest.mark.parametrize("exception", [
    "AND", "OR", "WITH", "(", ")", "LicenseRef-x", "DocumentRef-y", "LLVM-exception+",
])
def test_invalid_spdx_exception_is_rejected_even_from_registry(exception):
    assert not is_spdx_expression(f"MIT WITH {exception}", any_id=True)


@pytest.mark.parametrize("expression", [
    "GPL-1.0-or-later", "GPL-3.0-only", "LGPL-2.1-or-later", "AGPL-1.0-only", "AGPL-3.0-or-later",
    "GPL-2.0-only WITH Classpath-exception-2.0", "Apache-2.0 WITH LLVM-exception",
    "GPL-3.0-or-later WITH GCC-exception-3.1",
])
def test_spdx_ids_and_exceptions_in_package_declarations(expression):
    from binwitness.output import _spdx_license

    assert is_spdx_expression(expression)
    assert _spdx_license({"source": "package-lock v3", "expressions": [expression]}, {}) == expression


def test_spdx_ids_and_exceptions_must_be_known_for_package_declarations():
    assert not is_spdx_expression("AGPL-2.0-only")
    assert not is_spdx_expression("MIT WITH Made-up-exception")


@pytest.mark.parametrize("declared", [False, True])
def test_github_hash_hit_checks_npm_versions(tmp_path, declared):
    from test_scripts import POLYFILL, ROUTES, hash_hit, named, scan_tree

    path, hit = hash_hit(POLYFILL, "org/Next", "v15.0.2")
    files = {"static/js/polyfill.js": POLYFILL}
    if declared:
        files["package-lock.json"] = json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/next": {"version": "15.3.0"}}}).encode()
    result, _ = scan_tree(tmp_path, files, {**ROUTES, path: {**hit, "type": "gh"}})
    if declared:
        assert named(result) == {("next", "15.3.0")}
        assert len(result["components"][0]["locations"]) == 2
    else:
        assert not named(result)
        assert result["scripts_without_version"][0]["same_file_in"] == ["15.0.1", "15.0.2", "15.0.3"]


def test_github_hash_hit_with_matching_banner_keeps_the_stated_version(tmp_path):
    from test_scripts import JQUERY, hash_hit, named, release, scan_tree, versions

    path, hit = hash_hit(JQUERY, "org/jquery", "v3.6.0")
    routes = {path: {**hit, "type": "gh"}, "/packages/npm/jquery@3.6.0?": release(JQUERY), "registry.npmjs.org/jquery": versions("3.6.0")}
    result, _ = scan_tree(tmp_path, {"static/js/jquery.js": JQUERY}, routes)
    assert named(result) == {("jquery", "3.6.0")}
    assert result["components"][0]["confidence"] == "exact"


@pytest.mark.parametrize("version", ["1.0.0rc1", "1.0.0beta.2", "v1.0.0a"])
def test_an_npm_prerelease_without_its_hyphen_is_one(version):
    """Packages published before npm asked for semver have them, and npm reads them so."""
    assert prerelease("npm", version) and compare("npm", "0.9.9", version) < 0 < compare("npm", "1.0.0", version)
    assert compare("npm", version, "1.0.0-" + version.lstrip("v")[5:]) == 0
    assert not prerelease("npm", "1.0.0+rc1") and compare("npm", "1.0.0+rc1", "1.0.0") == 0


@pytest.mark.parametrize("written, expected", [(r"\uD83D\uDE00", "\U0001f600"), (r"\uD800", "\ufffd")], ids=["a pair", "half of one"])
def test_a_character_written_as_two_in_a_properties_file(written, expected):
    """Half of one stopped the scan: it cannot be written to the result."""
    found = jar_facts("a.jar", make_zip({"META-INF/maven/g/a/pom.properties": f"groupId=g\nartifactId=a\nversion=1{written}\n"}))
    assert found.coordinate == ("g", "a", f"1{expected}")
