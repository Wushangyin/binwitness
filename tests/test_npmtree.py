"""What requires an npm package: the declared ranges, the dependency graph of each lock file, and what a scan says."""
import csv
import json
import re

import pytest

from binwitness import npmtree, tree
from binwitness.mcp_server import Config, Service
from binwitness.net import Net
from binwitness.npm import yarn_entries
from binwitness.output import render_summary, write_all
from binwitness.scan import Options, scan
from binwitness.versions import maven_accepts, npm_accepts

from helpers import ScriptedTransport


@pytest.mark.parametrize("wanted, inside, outside", [
    ("^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0", "2.0.0-rc.1", "1.3.0-beta"]),
    ("^0.2.3", ["0.2.3", "0.2.9"], ["0.3.0"]),
    ("^0.0.3", ["0.0.3"], ["0.0.4"]),
    ("^0.0", ["0.0.9"], ["0.1.0"]),
    ("^0", ["0.9.0"], ["1.0.0"]),
    ("~1.2.3", ["1.2.9"], ["1.3.0", "1.2.2"]),
    ("~> 1.2", ["1.2.0"], ["1.3.0"]),
    ("~1", ["1.9.0"], ["2.0.0"]),
    ("1.2.3", ["1.2.3", "1.2.3+build"], ["1.2.4"]),
    ("=v1.2.3", ["1.2.3"], ["1.2.4"]),
    ("1.x", ["1.0.0", "1.9.9"], ["2.0.0"]),
    ("1.2.*", ["1.2.7"], ["1.3.0"]),
    # Whatever version is the latest, which can be a pre-release.
    ("", ["0.1.0", "9.0.0", "1.0.0-rc.1"], []),
    ("*", ["9.0.0", "1.0.0-rc.1"], []),
    ("npm:other@*", ["1.0.0-rc.1"], []),
    (">=0", ["9.0.0"], ["1.0.0-rc.1"]),
    ("<*", [], ["1.0.0", "1.0.0-rc.1"]),
    (">1.2", ["1.3.0"], ["1.2.9"]),
    (">1", ["2.0.0"], ["1.9.9"]),
    ("<=1.2", ["1.2.9"], ["1.3.0"]),
    ("<2 >= 1.4.1", ["1.4.1", "1.9.0"], ["1.4.0", "2.0.0"]),
    ("<1.2.x", ["1.1.9"], ["1.2.0"]),
    ("1.2 - 2.3", ["1.2.0", "2.3.9"], ["2.4.0"]),
    ("1.2.3 - 2.3.4", ["2.3.4"], ["2.3.5"]),
    ("^1.0.0 || ^3.0.0||5", ["1.5.0", "3.1.0", "5.9.0"], ["2.0.0", "4.0.0"]),
    ("^1.2.3-beta.2", ["1.2.3-beta.4", "1.2.3", "1.3.0"], ["1.2.3-beta.1", "1.2.4-beta.2"]),
    ("npm:other@^1.0.0", ["1.5.0"], ["2.0.0"]),
    ("npm:@scope/other@^1.0.0", ["1.5.0"], ["2.0.0"]),
    ("npm:@11ty/other@^1.0.0", ["1.5.0"], ["2.0.0"]),
    ("npm:7zip-bin@^1.0.0", ["1.5.0"], ["2.0.0"]),
    ("npm:x@^1.0.0", ["1.5.0"], ["2.0.0"]),
    ("npm:^1.0.0", ["1.5.0"], ["2.0.0"]),
])
def test_an_npm_range_accepts_what_npm_installs_for_it(wanted, inside, outside):
    assert [v for v in inside if npm_accepts(wanted, v) is not True] == []
    assert [v for v in outside if npm_accepts(wanted, v) is not False] == []


@pytest.mark.parametrize("wanted, inside, outside", [
    ("[1.0,2.0)", ["1.0", "1.0.0", "1.9.9"], ["0.9", "2.0", "2.0.0"]), ("(1.0,2.0]", ["1.0.1", "2.0"], ["1.0", "2.0.1"]),
    ("[1.0]", ["1.0", "1.0.0"], ["1.0.1"]), ("(,1.0]", ["0.1", "1.0"], ["1.1"]), ("[1.5,)", ["1.5", "9"], ["1.4", "1.5-beta-1"]),
    ("(,1.0],[1.2,)", ["1.0", "1.2"], ["1.1"]), ("(,1.1),(1.1,)", ["1.0", "1.2"], ["1.1"]), (" [ 1.0 , 2.0 ] ", ["1.5"], ["2.5"]),
    # As Ivy and Gradle write them too.
    ("[1.0,2.0[", ["1.0"], ["2.0"]), ("]1.0,2.0]", ["2.0"], ["1.0"]), ("1.2.+", ["1.2.0", "1.2.9"], ["1.20", "1.3.0"]), ("+", ["1", "2.0"], []),
])
def test_a_maven_range_accepts_what_is_in_it(wanted, inside, outside):
    assert [v for v in inside if maven_accepts(wanted, v) is not True] == []
    assert [v for v in outside if maven_accepts(wanted, v) is not False] == []


@pytest.mark.parametrize("wanted", ["1.0", "${revision}", "[${low},2.0)", "latest.release", "LATEST", "[1.0", "[1.0,2.0", "[1.0 2.0]", "", "[]", "[,]x"])
def test_what_is_no_maven_range_is_not_judged(wanted):
    assert maven_accepts(wanted, "1.0") is None


@pytest.mark.parametrize("wanted", ["latest", "github:a/b", "file:../x", "workspace:*", "https://x/y.tgz", "^1.2.3 foo",
                                    "1.2.3.4", "npm:other", "npm:7zip-bin", None])
def test_what_is_not_a_range_of_versions_is_not_judged(wanted):
    assert npm_accepts(wanted, "1.2.3") is None


# One project in every format: express leads to qs 6.7.0 through body-parser, which asks for exactly that version, and
# so does tool, a development dependency, through an alias of body-parser. express has a qs 6.9.0 of its own besides.
MANIFEST = {"name": "app", "dependencies": {"express": "^4.17.0"}, "devDependencies": {"tool": "~2.0.0"}}
V3 = {"lockfileVersion": 3, "packages": {
    "": MANIFEST,
    "node_modules/express": {"version": "4.17.1", "dependencies": {"body-parser": "1.19.0", "qs": "^6.5.0"}},
    "node_modules/express/node_modules/qs": {"version": "6.9.0"},
    "node_modules/body-parser": {"version": "1.19.0", "dependencies": {"qs": "6.7.0", "absent": "^1.0.0"}},
    "node_modules/qs": {"version": "6.7.0"},
    "node_modules/tool": {"version": "2.0.1", "dev": True, "optionalDependencies": {"parser": "npm:body-parser@^1.0.0"}},
    "node_modules/parser": {"name": "body-parser", "version": "1.19.0", "dev": True, "dependencies": {"qs": "6.7.0"}}}}
V1 = {"lockfileVersion": 1, "requires": True, "dependencies": {
    "express": {"version": "4.17.1", "requires": {"body-parser": "1.19.0", "qs": "^6.5.0"},
                "dependencies": {"qs": {"version": "6.9.0"}}},
    "body-parser": {"version": "1.19.0", "requires": {"qs": "6.7.0"}},
    "qs": {"version": "6.7.0"},
    "tool": {"version": "2.0.1", "dev": True, "requires": {"parser": "npm:body-parser@^1.0.0"}},
    "parser": {"version": "npm:body-parser@1.19.0", "dev": True, "requires": {"qs": "6.7.0"}}}}
YARN = """# yarn lockfile v1


body-parser@1.19.0:
  version "1.19.0"
  dependencies:
    qs "6.7.0"

express@^4.17.0:
  version "4.17.1"
  resolved "https://registry.yarnpkg.com/express/-/express-4.17.1.tgz#aa"
  dependencies:
    body-parser "1.19.0"
    qs "^6.5.0"

"parser@npm:body-parser@^1.0.0":
  version "1.19.0"
  dependencies:
    qs "6.7.0"

qs@6.7.0:
  version "6.7.0"

qs@^6.5.0:
  version "6.9.0"

tool@~2.0.0:
  version "2.0.1"
  optionalDependencies:
    parser "npm:body-parser@^1.0.0"
"""
BERRY = """__metadata:
  version: 6

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    express: ^4.17.0
    tool: ~2.0.0
  languageName: unknown

"body-parser@npm:1.19.0, body-parser@npm:^1.0.0":
  version: 1.19.0
  resolution: "body-parser@npm:1.19.0"
  dependencies:
    qs: 6.7.0
  checksum: aa

"express@npm:^4.17.0":
  version: 4.17.1
  resolution: "express@npm:4.17.1"
  dependencies:
    body-parser: "npm:1.19.0"
    qs: "npm:^6.5.0"

"qs@npm:6.7.0":
  version: 6.7.0
  resolution: "qs@npm:6.7.0"

"qs@npm:^6.5.0":
  version: 6.9.0
  resolution: "qs@npm:6.9.0"

"parser@npm:body-parser@^1.0.0":
  version: 1.19.0
  resolution: "body-parser@npm:1.19.0"
  dependencies:
    qs: 6.7.0

"tool@npm:~2.0.0":
  version: 2.0.1
  resolution: "tool@npm:2.0.1"
  dependencies:
    parser: "npm:body-parser@^1.0.0"
"""
PNPM9 = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      express:
        specifier: ^4.17.0
        version: 4.17.1
    devDependencies:
      tool:
        specifier: ~2.0.0
        version: 2.0.1(qs@6.7.0)

packages:

  body-parser@1.19.0:
    resolution: {integrity: aa}

  express@4.17.1:
    resolution: {integrity: aa}

  qs@6.7.0:
    resolution: {integrity: aa}

  qs@6.9.0:
    resolution: {integrity: aa}

  tool@2.0.1:
    resolution: {integrity: aa}

snapshots:

  body-parser@1.19.0:
    dependencies:
      qs: 6.7.0

  express@4.17.1:
    dependencies:
      body-parser: 1.19.0
      qs: 6.9.0

  qs@6.7.0: {}

  qs@6.9.0: {}

  tool@2.0.1(qs@6.7.0):
    optionalDependencies:
      parser: body-parser@1.19.0
"""
PNPM6 = """lockfileVersion: '6.0'

dependencies:
  express:
    specifier: ^4.17.0
    version: 4.17.1

devDependencies:
  tool:
    specifier: ~2.0.0
    version: 2.0.1(qs@6.7.0)

packages:

  /body-parser@1.19.0:
    resolution: {integrity: aa}
    dependencies:
      qs: 6.7.0
    dev: false

  /express@4.17.1:
    resolution: {integrity: aa}
    dependencies:
      body-parser: 1.19.0
      qs: 6.9.0
    dev: false

  /qs@6.7.0:
    resolution: {integrity: aa}

  /qs@6.9.0:
    resolution: {integrity: aa}
    dev: false

  /tool@2.0.1(qs@6.7.0):
    resolution: {integrity: aa}
    dependencies:
      parser: /body-parser@1.19.0
    dev: true
"""
PNPM5 = """lockfileVersion: 5.4

specifiers:
  express: ^4.17.0
  tool: ~2.0.0

dependencies:
  express: 4.17.1

devDependencies:
  tool: 2.0.1_qs@6.7.0

packages:

  /body-parser/1.19.0:
    resolution: {integrity: aa}
    dependencies:
      qs: 6.7.0
    dev: false

  /express/4.17.1:
    resolution: {integrity: aa}
    dependencies:
      body-parser: 1.19.0
      qs: 6.9.0
    dev: false

  /qs/6.7.0:
    resolution: {integrity: aa}

  /qs/6.9.0:
    resolution: {integrity: aa}
    dev: false

  /tool/2.0.1_qs@6.7.0:
    resolution: {integrity: aa}
    dependencies:
      parser: /body-parser/1.19.0
    dev: true
"""


def introduced(filename, text, name="qs", version="6.7.0", manifests=None):
    data = text if isinstance(text, str) else json.dumps(text)
    return npmtree.introduced(npmtree.read(filename, data.encode(), manifests or {}), name, version)


@pytest.mark.parametrize("filename, text, manifests, ranges, scopes", [
    ("package-lock.json", V3, None, True, True),
    ("package-lock.json", V1, {"": MANIFEST}, True, True),
    ("yarn.lock", YARN, {"": MANIFEST}, True, True),
    # As npm 7 and 8 leave one they bring up to date: with quotation marks around every name.
    ("yarn.lock", re.sub(r"(?m)^( +)([\w-]+) (?=\")", r'\1"\2" ', YARN), {"": MANIFEST}, True, True),
    ("yarn.lock", BERRY, {"": MANIFEST}, True, True),
    ("yarn.lock", BERRY, None, True, False),
    ("pnpm-lock.yaml", PNPM9, None, False, True),
    ("pnpm-lock.yaml", PNPM6, None, False, True),
    ("pnpm-lock.yaml", PNPM5, None, False, True),
], ids=["v3", "v1", "yarn", "yarn-by-npm", "berry", "berry-alone", "pnpm9", "pnpm6", "pnpm5"])
def test_every_lock_format_tells_what_brings_a_package_in(filename, text, manifests, ranges, scopes):
    found = introduced(filename, text, manifests=manifests)
    assert found["direct"] is False
    assert found["required_by"] == [{"package": "body-parser@1.19.0", "range": "6.7.0" if ranges else None}]
    # What ships comes first.
    assert found["paths"] == [
        {"scope": "runtime" if scopes else "unknown", "path": ["express@4.17.1", "body-parser@1.19.0", "qs@6.7.0"]},
        {"scope": "dev" if scopes else "unknown", "path": ["tool@2.0.1", "body-parser@1.19.0", "qs@6.7.0"]}]
    assert found["paths_total"] == 2
    direct = introduced(filename, text, "express", "4.17.1", manifests)
    assert direct["direct"] is True and direct["paths"][0]["path"] == ["express@4.17.1"]
    # None: the project itself.
    assert direct["required_by"] == [{"package": None, "range": "^4.17.0"}]


@pytest.mark.parametrize("filename, text", [("package-lock.json", V1), ("yarn.lock", YARN)])
def test_a_lock_that_does_not_name_the_projects_own_requirements_says_only_who_requires_the_package(filename, text):
    found = introduced(filename, text)
    assert (found["direct"], found["paths"], found["paths_total"]) == (None, [], 0)
    assert found["required_by"] == [{"package": "body-parser@1.19.0", "range": "6.7.0"}]


def test_the_requirements_of_workspaces_count_as_the_projects():
    lock = {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["packages/*"]}, "packages/a": {"name": "a", "version": "1.0.0", "dependencies": {
            "b": "1.0.0", "qs": "^6.0.0"}},
        "packages/a/node_modules/qs": {"version": "6.7.0"}, "node_modules/a": {"resolved": "packages/a", "link": True},
        "packages/b": {"name": "b", "version": "1.0.0"}, "node_modules/b": {"resolved": "packages/b", "link": True}}}
    assert introduced("package-lock.json", lock)["paths"] == [{"scope": "runtime", "path": ["qs@6.7.0"]}]
    manifests = {"": {"workspaces": {"packages": ["packages/**"]}}, "packages/x/a": {"dependencies": {"express": "^4.17.0"}},
                 "fixtures/b": {"dependencies": {"tool": "~2.0.0"}}}
    assert [p["path"][0] for p in introduced("yarn.lock", YARN, manifests=manifests)["paths"]] == ["express@4.17.1"]


def test_a_cycle_ends_and_many_paths_are_counted():
    packages = {"": {"dependencies": {f"d{i:02}": "*" for i in range(30)}}, "node_modules/qs": {
        "version": "6.7.0", "dependencies": {"d00": "*"}}}
    packages |= {f"node_modules/d{i:02}": {"version": "1.0.0", "dependencies": {"qs": "*"}} for i in range(30)}
    found = introduced("package-lock.json", {"packages": packages})
    assert (len(found["paths"]), found["paths_total"]) == (tree.PATHS_KEPT, 30)
    assert found["paths"][0]["path"] == ["d00@1.0.0", "qs@6.7.0"] and len(found["required_by"]) == 30


def test_what_the_ways_that_are_not_listed_go_through_is_told():
    packages = {"": {"dependencies": {f"d{i:02}": "*" for i in range(12)}}, "node_modules/qs": {"version": "6.7.0"}, "node_modules/m": {
        "version": "2.0.0", "dependencies": {"qs": "*"}}}
    packages |= {f"node_modules/d{i:02}": {"version": "1.0.0", "dependencies": {"m": "*"}} for i in range(12)}
    found = introduced("package-lock.json", {"packages": packages})
    assert (len(found["paths"]), found["paths_total"], found["through"]) == (tree.PATHS_KEPT, 12, ["d10@1.0.0", "d11@1.0.0"])
    # Nor is a longer way listed where there is a shorter one.
    packages = {"": {"dependencies": {"d": "*"}}, "node_modules/qs": {"version": "6.7.0"}, "node_modules/d": {
        "version": "1.0.0", "dependencies": {"qs": "*", "e": "*"}}}
    packages |= {f"node_modules/{name}": {"version": "1.0.0", "dependencies": {needs: "*"}} for name, needs in (("e", "m"), ("m", "qs"))}
    found = introduced("package-lock.json", {"packages": packages})
    assert (found["paths_total"], found["through"]) == (1, ["e@1.0.0"])
    # It is there whenever a way is left out, and only when there is something to say otherwise.
    packages = {"": {"dependencies": {f"d{i:02}": "*" for i in range(12)}}, "node_modules/qs": {"version": "6.7.0"}}
    packages |= {f"node_modules/d{i:02}": {"version": "1.0.0", "dependencies": {"qs": "*"}} for i in range(12)}
    assert introduced("package-lock.json", {"packages": packages})["through"] == []
    del packages["node_modules/d11"], packages["node_modules/d10"]
    assert "through" not in introduced("package-lock.json", {"packages": packages})


@pytest.mark.parametrize("filename, text", [
    ("package-lock.json", "{"), ("package-lock.json", "[]"), ("package-lock.json", '{"packages": {"": 1, "node_modules/a": 2}}'),
    ("package-lock.json", '{"packages": {"": {"dependencies": ["a"]}, "node_modules/a": {"version": 1, "dependencies": 3}}}'),
    ("package-lock.json", '{"dependencies": {"a": {"version": "1.0.0", "requires": true, "dependencies": []}}}'),
    ("yarn.lock", "a b c\n    d\n"), ("pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      a:\n"), ("yarn.lock", "")])
def test_a_damaged_lock_gives_no_relations(filename, text):
    found = introduced(filename, text, manifests={"": {"dependencies": 5, "workspaces": 7}, "x": {}})
    assert found["required_by"] == [] and found["paths"] == []


def osv(id_, name, fixed):
    return {"id": id_, "modified": "2026-01-01T00:00:00Z", "aliases": [], "summary": f"flaw in {name}",
            "database_specific": {"severity": "HIGH"}, "affected": [{
                "package": {"ecosystem": "npm", "name": name},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


RECORDS = {"qs": osv("GHSA-qs", "qs", "6.7.3"), "express": osv("GHSA-express", "express", "4.18.0")}
PUBLISHED = {"qs": ["6.7.0", "6.7.3"], "express": ["4.17.1", "4.18.0"]}


def npm_registry():
    def queried(method, url, body):
        asked = json.loads(body)
        if "queries" not in asked:
            return {"vulns": [RECORDS[asked["package"]["name"]]]}
        return {"results": [{"vulns": [{"id": RECORDS[q["package"]["name"]]["id"], "modified": "2026-01-01T00:00:00Z"}]}
                            if (q["package"]["name"], q["version"]) in (("qs", "6.7.0"), ("express", "4.17.1")) else {}
                            for q in asked["queries"]]}
    return ScriptedTransport({
        "/v1/query": queried, "/v1/vulns/GHSA-qs": RECORDS["qs"], "/v1/vulns/GHSA-express": RECORDS["express"],
        **{f"registry.npmjs.org/{name}": {"versions": {v: {} for v in versions}} for name, versions in PUBLISHED.items()}})


def scanned(tmp_path, files, **options):
    app = tmp_path / "app"
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_text(content if isinstance(content, str) else json.dumps(content))
    net = Net(tmp_path / "cache", transport=npm_registry(), sleep=lambda s: None)
    return scan([app], net, Options(licenses=False, **options))


def test_a_scan_names_what_brings_a_vulnerable_npm_package_in_and_whether_its_fix_is_in_range(tmp_path):
    result = scanned(tmp_path, {"package-lock.json": V3, "package.json": MANIFEST})
    items = {(c["name"], c["version"]): c for c in result["components"]}
    qs = items["qs", "6.7.0"]
    entry, = qs["introduced_by"]
    assert (entry["lockfile"], entry["direct"], entry["paths_total"]) == ("app/package-lock.json", False, 2)
    held, = [c for c in qs["upgrade"]["caveats"] if c["code"] == "held-by-range"]
    assert held["requirers"] == "body-parser@1.19.0 (6.7.0)" and "6.7.3" in held["text"]
    express = items["express", "4.17.1"]
    assert express["introduced_by"][0]["direct"] is True
    assert "within-ranges" in [c["code"] for c in express["upgrade"]["caveats"]]
    # Nothing to look for in a package without findings; and an npm package's name is no jar's saying.
    assert "introduced_by" not in items["body-parser", "1.19.0"]
    assert "coordinates-unverified" not in [c["code"] for c in qs["upgrade"]["caveats"]]
    summary = render_summary(result)
    line, = [x for x in summary.splitlines() if "GHSA-qs" in x]
    assert "upgrade to 6.7.3, brought in by express@4.17.1 and 1 more" in line
    assert "brought in" not in next(x for x in summary.splitlines() if "GHSA-express" in x)


def test_ranges_that_are_not_stated_are_not_judged(tmp_path):
    result = scanned(tmp_path, {"pnpm-lock.yaml": PNPM9})
    qs, = [c for c in result["components"] if (c["name"], c["version"]) == ("qs", "6.7.0")]
    assert qs["introduced_by"][0]["paths"][0]["path"][0] == "express@4.17.1"
    assert not {"held-by-range", "within-ranges"} & {c["code"] for c in qs["upgrade"]["caveats"]}


def test_the_manifests_of_a_yarn_project_are_read_and_an_installed_tree_does_not_repeat_its_lock(tmp_path):
    hidden = {"packages": {k: v for k, v in V3["packages"].items() if k}}
    result = scanned(tmp_path, {
        "one/yarn.lock": YARN, "one/package.json": {"workspaces": ["packages/*"]}, "one/packages/a/package.json": MANIFEST,
        "one/examples/b/package.json": {"dependencies": {"qs": "6.7.0"}},
        "two/package-lock.json": V3, "two/node_modules/.package-lock.json": hidden,
        "three/node_modules/.package-lock.json": hidden, "three/package.json": MANIFEST})
    qs, = [c for c in result["components"] if (c["name"], c["version"]) == ("qs", "6.7.0")]
    assert [(e["lockfile"], e["direct"], e["paths_total"]) for e in qs["introduced_by"]] == [
        ("app/one/yarn.lock", False, 2), ("app/three/node_modules/.package-lock.json", False, 2),
        ("app/two/package-lock.json", False, 2)]


def test_what_brings_a_package_in_is_in_the_components_table_and_the_mcp_answers(tmp_path):
    result = scanned(tmp_path, {"package-lock.json": V3})
    write_all(result, tmp_path / "results" / "one")
    with open(tmp_path / "results" / "one" / "components.csv", encoding="utf-8-sig", newline="") as file:
        rows = {row["purl"]: row for row in csv.DictReader(file)}
    assert list(rows["pkg:npm/qs@6.7.0"])[-3:] == ["brought in by", "vulnerabilities as a product", "why no license"]
    assert rows["pkg:npm/qs@6.7.0"]["brought in by"] == (
        "express@4.17.1 > body-parser@1.19.0 > qs@6.7.0; tool@2.0.1 > body-parser@1.19.0 > qs@6.7.0")
    assert rows["pkg:npm/express@4.17.1"]["brought in by"] == "the project itself"
    assert rows["pkg:npm/body-parser@1.19.0"]["brought in by"] == ""
    served = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(tmp_path / "c", offline=True))
    scan_id = served.open_result(str(tmp_path / "results" / "one"))["scan_id"]
    step = next(s for s in served.upgrade_plan(scan_id)["plan"] if s["component"] == "pkg:npm/qs@6.7.0")
    assert step["brought_in_by"] == {"direct": False, "total": 2, "paths": [
        "express@4.17.1 > body-parser@1.19.0 > qs@6.7.0", "tool@2.0.1 > body-parser@1.19.0 > qs@6.7.0"]}
    assert any("body-parser@1.19.0 (6.7.0)" in text for text in step["caveats"])
    component = served.get_component(scan_id, "pkg:npm/qs@6.7.0")["component"]
    assert component["introduced_by"][0]["required_by"] == [{"package": "body-parser@1.19.0", "range": "6.7.0"}]
    # Where the files are is told when asked for, as for the component itself.
    assert "lockfile" not in component["introduced_by"][0]
    located = served.get_component(scan_id, "pkg:npm/qs@6.7.0", include_locations=True)["component"]
    assert located["introduced_by"][0]["lockfile"] == "app/package-lock.json"


BUNDLED3 = {"packages": {
    "": {"dependencies": {"npm": "^8.0.0", "qs": "^6.7.0"}, "bundleDependencies": ["qs"]},
    "node_modules/npm": {"version": "8.1.0", "dependencies": {"request": "^2.0.0"}},
    "node_modules/npm/node_modules/request": {"version": "2.88.2", "inBundle": True, "dependencies": {"qs": "^6.5.0"}},
    "node_modules/npm/node_modules/qs": {"version": "6.7.0", "inBundle": True},
    "node_modules/qs": {"version": "6.7.0", "inBundle": True}}}
BUNDLED1 = {"lockfileVersion": 1, "dependencies": {
    "npm": {"version": "8.1.0", "requires": {"request": "^2.0.0"}, "dependencies": {
        "request": {"version": "2.88.2", "bundled": True, "requires": {"qs": "^6.5.0"}},
        # What npm 6 leaves of a copy it did not fetch by itself.
        "qs": {"version": "6.7.0", "resolved": False}}},
    "qs": {"version": "6.7.0", "bundled": True}}}


@pytest.mark.parametrize("lock", [BUNDLED3, BUNDLED1], ids=["v3", "v1"])
def test_a_copy_shipped_inside_another_package_names_the_package_that_ships_it(lock):
    tree = npmtree.read("package-lock.json", json.dumps(lock).encode(), {"": BUNDLED3["packages"][""]})
    # The project's own bundle is made of what its lock file says, so that copy is like any other.
    assert npmtree.introduced(tree, "qs", "6.7.0")["required_by"] == [
        {"package": None, "range": "^6.7.0"}, {"package": "request@2.88.2", "range": "^6.5.0", "bundled_in": "npm@8.1.0"}]


def test_a_fix_within_range_does_not_reach_a_copy_shipped_inside_another_package(tmp_path):
    result = scanned(tmp_path, {"package-lock.json": BUNDLED3})
    qs, = [c for c in result["components"] if c["name"] == "qs"]
    caveats = {c["code"]: c for c in qs["upgrade"]["caveats"]}
    assert caveats["embedded-in-host"]["hosts"] == "npm@8.1.0" and "within-ranges" not in caveats
    only = json.loads(json.dumps(BUNDLED3))
    del only["packages"]["node_modules/npm"], only["packages"]["node_modules/npm/node_modules/request"]
    del only["packages"]["node_modules/npm/node_modules/qs"], only["packages"][""]["dependencies"]["npm"]
    qs, = [c for c in scanned(tmp_path / "2", {"package-lock.json": only})["components"] if c["name"] == "qs"]
    assert [c["code"] for c in qs["upgrade"]["caveats"]] == ["within-ranges"]


FILE5 = """lockfileVersion: 5.4

specifiers:
  local: file:./local

dependencies:
  local: file:local

packages:

  /slash/5.1.0:
    resolution: {integrity: sha512-aa}
    dev: false

  file:local:
    resolution: {directory: local, type: directory}
    name: local
    dependencies:
      slash: 5.1.0
    dev: false
"""
FILE6 = FILE5.replace("5.4", "'6.0'").replace("/slash/5.1.0", "/slash@5.1.0").replace("""specifiers:
  local: file:./local

dependencies:
  local: file:local
""", """dependencies:
  local:
    specifier: file:./local
    version: file:local
""")
FILE9 = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      local:
        specifier: file:./local
        version: file:local

packages:

  local@file:local:
    resolution: {directory: local, type: directory}

  slash@5.1.0:
    resolution: {integrity: sha512-aa}

snapshots:

  local@file:local:
    dependencies:
      slash: 5.1.0

  slash@5.1.0: {}
"""


@pytest.mark.parametrize("lock, local", [(FILE5, "file:local"), (FILE6, "file:local"), (FILE9, "local@file:local")],
                         ids=["pnpm5", "pnpm6", "pnpm9"])
def test_the_way_leads_through_a_local_folder(lock, local):
    found = npmtree.introduced(npmtree.read("pnpm-lock.yaml", lock.encode(), {}), "slash", "5.1.0")
    assert found["direct"] is False
    assert found["paths"] == [{"scope": "runtime", "path": [local, "slash@5.1.0"]}]


def test_a_copy_that_nothing_requires_is_still_told_to_come_with_its_host(tmp_path):
    lock = {"packages": {
        "": {"dependencies": {"host": "^1.0.0", "qs": "^6.7.0"}}, "node_modules/qs": {"version": "6.7.0"},
        "node_modules/host": {"version": "1.0.0"},
        "node_modules/host/node_modules/qs": {"version": "6.7.0", "inBundle": True}}}
    qs, = [c for c in scanned(tmp_path, {"package-lock.json": lock})["components"] if c["name"] == "qs"]
    assert qs["introduced_by"][0]["required_by"] == [
        {"package": None, "range": "^6.7.0"}, {"package": "host@1.0.0", "range": None, "bundled_in": "host@1.0.0"}]
    caveats = {c["code"]: c for c in qs["upgrade"]["caveats"]}
    assert caveats["embedded-in-host"]["hosts"] == "host@1.0.0" and "within-ranges" not in caveats


ONLY_QS = {"packages": {"": {"dependencies": {"qs": "^6.7.0"}}, "node_modules/qs": {"version": "6.7.0"}}}


@pytest.mark.parametrize("elsewhere, enough", [
    ({}, True),
    ({"a/node_modules/qs/package.json": {"name": "qs", "version": "6.7.0"},
      "a/node_modules/.package-lock.json": {"packages": {"node_modules/qs": {"version": "6.7.0"}}}}, True),
    ({"b/node_modules/qs/package.json": {"name": "qs", "version": "6.7.0"}}, False),
    ({"b/package-lock.json": {"packages": {"node_modules/qs": {"version": "6.7.0"}}}}, False),
], ids=["one lock", "installed from it", "installed without a lock", "a lock that does not say why"])
def test_a_lock_file_is_enough_only_where_every_copy_comes_from_one(tmp_path, elsewhere, enough):
    files = {"a/package-lock.json": ONLY_QS, "a/package.json": ONLY_QS["packages"][""], **elsewhere}
    qs, = scanned(tmp_path, files)["components"]
    assert ("within-ranges" in [c["code"] for c in qs["upgrade"]["caveats"]]) is enough


@pytest.mark.parametrize("overrides, set_to, code", [
    ({"qs": "6.7.0"}, ["6.7.0"], "held-by-range"),
    ({"qs@^6.5.0": "~6.7.0"}, ["~6.7.0"], "within-ranges"),
    ({"express": {".": "4.17.1", "qs": "6.7.0"}}, ["6.7.0"], "held-by-range"),
    ({"qs": {".": "6.7.0", "side-channel": "1.0.0"}}, ["6.7.0"], "held-by-range"),
    ({"qs": "$pinned"}, ["6.7.0"], "held-by-range"),
    ({"qs": "file:./qs"}, ["file:./qs"], None),             # not to be judged, so nothing is promised
    ({"other": {"qs": "6.9.0"}}, None, "within-ranges"),    # not what this copy was set to
    ({"express": 5, "qs": None}, None, "within-ranges"),
])
def test_what_the_project_overrides_decides_whether_the_lock_file_is_enough(tmp_path, overrides, set_to, code):
    manifest = {"dependencies": {"express": "^4.17.0"}, "devDependencies": {"pinned": "6.7.0"}, "overrides": overrides}
    lock = {"packages": {"": {k: v for k, v in manifest.items() if k != "overrides"},
                         "node_modules/express": {"version": "4.17.1", "dependencies": {"qs": "^6.5.0"}},
                         "node_modules/qs": {"version": "6.7.0"}}}
    result = scanned(tmp_path, {"package-lock.json": lock, "package.json": manifest})
    qs, = [c for c in result["components"] if c["name"] == "qs"]
    assert qs["introduced_by"][0].get("overrides") == set_to
    judged = {c["code"]: c for c in qs["upgrade"]["caveats"] if c["code"] in ("held-by-range", "within-ranges")}
    assert list(judged) == ([code] if code else [])
    if code == "held-by-range":
        assert judged[code]["requirers"] == "the project's overrides (6.7.0)"


YARN1_QS = """# yarn lockfile v1


express@^4.17.0:
  version "4.17.1"
  dependencies:
    qs "^6.5.0"

other@^1.0.0:
  version "1.0.0"
  dependencies:
    qs "^6.9.0"

{first}:
  version "6.7.0"

qs@^6.9.0:
  version "6.9.0"
"""
BERRY_QS = """__metadata:
  version: 8

"express@npm:^4.17.0":
  version: 4.17.1
  resolution: "express@npm:4.17.1"
  dependencies:
    qs: "npm:^6.5.0"

"other@npm:^1.0.0":
  version: 1.0.0
  resolution: "other@npm:1.0.0"
  dependencies:
    qs: "npm:^6.9.0"

"qs@npm:6.7.0":
  version: 6.7.0
  resolution: "qs@npm:6.7.0"

"qs@npm:^6.9.0":
  version: 6.9.0
  resolution: "qs@npm:6.9.0"
"""


@pytest.mark.parametrize("lock", [
    YARN1_QS.format(first="qs@6.7.0, qs@^6.5.0"), YARN1_QS.format(first="qs@6.7.0"), BERRY_QS])
@pytest.mark.parametrize("key", ["express/qs", "express/**/qs", "**/qs", "qs", "express@npm:4.17.1/qs", "qs@npm:^6.5.0"])
def test_what_yarns_resolutions_set_is_followed_and_told(tmp_path, lock, key):
    manifest = {"dependencies": {"express": "^4.17.0", "other": "^1.0.0"}, "resolutions": {key: "6.7.0"}}
    result = scanned(tmp_path, {"yarn.lock": lock, "package.json": manifest})
    qs, = [c for c in result["components"] if (c["name"], c["version"]) == ("qs", "6.7.0")]
    entry, = qs["introduced_by"]
    assert entry["required_by"] == [{"package": "express@4.17.1", "range": "^6.5.0"}] and entry["overrides"] == ["6.7.0"]
    held, = [c for c in qs["upgrade"]["caveats"] if c["code"] == "held-by-range"]
    assert held["requirers"] == "the project's resolutions (6.7.0)"


@pytest.mark.parametrize("key, name", [("@scope/lib", "@scope/lib"), ("a/@scope/lib", "@scope/lib"),
                                       ("@scope/lib@npm:^1.0.0", "@scope/lib"), ("@scope/a/lib", "lib")])
def test_a_resolution_is_for_the_last_package_it_names(key, name):
    lock = f"# yarn lockfile v1\n\n\n\"{name}@1.0.0\":\n  version \"1.0.0\"\n"
    found = introduced("yarn.lock", lock, name, "1.0.0", manifests={"": {"resolutions": {key: "1.0.0"}}})
    assert found["overrides"] == ["1.0.0"]


def test_a_patched_package_is_required_like_the_one_it_patches():
    lock = """__metadata:
  version: 8

"express@npm:^4.17.0":
  version: 4.17.1
  resolution: "express@npm:4.17.1"
  dependencies:
    lodash: "npm:^4.17.15"

"lodash@npm:4.17.20":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"

"lodash@patch:lodash@npm%3A4.17.20#./lodash.patch":
  version: 4.17.20
  resolution: "lodash@patch:lodash@npm%3A4.17.20#./lodash.patch::version=4.17.20&hash=aa"
"""
    found = introduced("yarn.lock", lock, "lodash", "4.17.20", manifests={"": {"dependencies": {"express": "^4.17.0"}}})
    assert found["required_by"] == [{"package": "express@4.17.1", "range": "^4.17.15"}]
    assert [p["path"] for p in found["paths"]] == [["express@4.17.1", "lodash@4.17.20"]]


def test_a_workspace_is_not_taken_for_the_package_of_its_name():
    lock = """# yarn lockfile v1


config@^3.3.0:
  version "3.3.9"

tool@^1.0.0:
  version "1.0.0"
  dependencies:
    config "^3.3.0"
"""
    manifests = {"": {"workspaces": ["packages/*"]}, "packages/config": {"name": "config", "version": "1.0.0"},
                 "packages/a": {"name": "a", "dependencies": {"config": "1.0.0", "tool": "^1.0.0"}}}
    found = introduced("yarn.lock", lock, "config", "3.3.9", manifests=manifests)
    assert found["direct"] is False and found["required_by"] == [{"package": "tool@1.0.0", "range": "^3.3.0"}]


@pytest.mark.parametrize("lock", [
    # What npm 7 and later leave in node_modules: the workspaces, but not the project itself.
    {"packages": {"packages/a": {"version": "1.0.0", "dependencies": {"express": "^4.17.0"}},
                  "node_modules/a": {"resolved": "packages/a", "link": True},
                  "node_modules/express": {"version": "4.17.1", "dependencies": {"qs": "6.7.0"}},
                  "node_modules/qs": {"version": "6.7.0"}}},
    {"dependencies": {"express": {"version": "4.17.1", "requires": {"qs": "6.7.0"}}, "qs": {"version": "6.7.0"}}},
], ids=["installed", "v1"])
def test_the_manifests_tell_what_an_npm_lock_file_does_not(lock):
    manifests = {"": {"workspaces": ["packages/*"], "dependencies": {"qs": "^6.7.0"}},
                 "packages/a": {"dependencies": {"express": "^4.17.0"}}}
    found = introduced("package-lock.json", json.dumps(lock), manifests=manifests)
    assert found["direct"] is True and found["required_by"][0] == {"package": None, "range": "^6.7.0"}
    assert [p["path"] for p in found["paths"]] == [["qs@6.7.0"], ["express@4.17.1", "qs@6.7.0"]]


def test_a_project_given_file_by_file_has_its_workspaces(tmp_path):
    (tmp_path / "packages" / "a").mkdir(parents=True)
    (tmp_path / "packages" / "a" / "package.json").write_text(json.dumps(MANIFEST))
    (tmp_path / "package.json").write_text('{"workspaces": ["packages/*"]}')
    (tmp_path / "yarn.lock").write_text(YARN)
    net = Net(tmp_path / "cache", transport=npm_registry(), sleep=lambda s: None)
    result = scan([tmp_path / "yarn.lock", tmp_path / "package.json", tmp_path / "packages"], net, Options(licenses=False))
    qs, = [c for c in result["components"] if (c["name"], c["version"]) == ("qs", "6.7.0")]
    assert (qs["introduced_by"][0]["direct"], qs["introduced_by"][0]["paths_total"]) == (False, 2)


def test_workspaces_can_leave_folders_out_and_many_wildcards_end():
    lock = json.dumps({"dependencies": {"qs": {"version": "6.7.0"}}})
    wants = {"dependencies": {"qs": "6.7.0"}}
    def direct(patterns, folder):
        return introduced("package-lock.json", lock, manifests={"": {"workspaces": patterns}, folder: wants})["direct"]
    assert direct(["packages/**", "!packages/fixtures/**"], "packages/ui/button") is True
    assert direct(["packages/**", "!packages/fixtures/**"], "packages/fixtures/demo") is False
    assert direct(["!packages/a", "packages/*"], "packages/a") is True      # what comes later decides
    assert direct(["**/" * 14 + "pkg"], "d/" * 30 + "other") is False
    assert direct(["**/" * 14 + "pkg"], "d/" * 30 + "pkg") is True


def test_the_dependency_named_first_is_one_that_ships_whichever_lock_file_tells_it(tmp_path):
    def lock(name, group):
        return {"packages": {"": {group: {name: "1.0.0"}}, "node_modules/qs": {"version": "6.7.0"},
                             f"node_modules/{name}": {"version": "1.0.0", "dependencies": {"qs": "6.7.0"}}}}
    result = scanned(tmp_path, {"a/package-lock.json": lock("tool", "devDependencies"),
                                "b/package-lock.json": lock("shop", "dependencies")})
    line, = [x for x in render_summary(result).splitlines() if "GHSA-qs" in x]
    assert "brought in by shop@1.0.0 and 1 more" in line


def test_the_plan_does_not_say_that_a_dependency_of_the_project_brings_itself_in(tmp_path):
    write_all(scanned(tmp_path, {"package-lock.json": V3}), tmp_path / "results" / "one")
    served = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(tmp_path / "c", offline=True))
    plan = served.upgrade_plan(served.open_result(str(tmp_path / "results" / "one"))["scan_id"])["plan"]
    step, = [s for s in plan if s["component"] == "pkg:npm/express@4.17.1"]
    assert step["brought_in_by"] == {"direct": True, "paths": [], "total": 0}


# ---- which packages of a yarn.lock are for development only --------------------------------------------------

def lock1(**entries):
    """A yarn 1 lock file: "name@range" (several with ", ") -> (version, what it requires)."""
    return "# yarn lockfile v1\n\n\n" + "\n".join(
        ", ".join(f'"{spec}"' for spec in specs.split(", ")) + f':\n  version "{version}"\n'
        + ("  dependencies:\n" + "".join(f'    {name} "{stated}"\n' for name, stated in needs.items()) if needs else "")
        for specs, (version, needs) in entries.items())


def berry(entries, workspaces):
    """The same as yarn 2 and later write it, with the folders of the workspaces and what each requires."""
    def written(specs, version, resolution, needs):
        return f'"{specs}":\n  version: {version}\n  resolution: "{resolution}"\n' + (
            "  dependencies:\n" + "".join(f'    {name}: "{stated}"\n' for name, stated in needs.items()) if needs else "")
    return "\n".join(["__metadata:\n  version: 8\n"] + [
        written(specs, version, f"{specs[:specs.index('@', 1)]}@npm:{version}", needs)
        for specs, (version, needs) in entries.items()] + [
        written(f"{name}@workspace:{folder}", "0.0.0-use.local", f"{name}@workspace:{folder}", needs)
        for folder, (name, needs) in workspaces.items()])


SHIPS_AND_TESTS = {"web@^1.0": ("1.1.0", {"shared": "^3.0"}), "test@^2.0": ("2.2.0", {"shared": "^3.0", "only": "^4.0"}),
                   "shared@^3.0": ("3.3.0", {}), "only@^4.0": ("4.4.0", {})}
BOTH = {"dependencies": {"web": "^1.0"}, "devDependencies": {"test": "^2.0"}}
SCOPES = {"web@1.1.0": "runtime", "shared@3.3.0": "runtime", "test@2.2.0": "dev", "only@4.4.0": "dev"}


def scopes(text, manifests):
    listed = [package.package() for package in yarn_entries(text)]
    found = npmtree.yarn_scopes(text.encode(), manifests)
    return {"@".join(package): found.get("@".join(package), "unknown") for package in listed if package}


def as_berry(**more):
    entries = {specs.replace("@^", "@npm:^"): (version, {name: f"npm:{stated}" for name, stated in needs.items()})
               for specs, (version, needs) in {**SHIPS_AND_TESTS, **more}.items()}
    return berry(entries, {".": ("shop", {"web": "npm:^1.0", "test": "npm:^2.0"})})


@pytest.mark.parametrize("text", [lock1(**SHIPS_AND_TESTS), as_berry()], ids=["yarn1", "berry"])
def test_what_only_development_dependencies_lead_to_is_for_development(text):
    assert scopes(text, {"": BOTH}) == SCOPES
    # Asked for both ways, it ships.
    both = {**BOTH, "optionalDependencies": {"test": "^2.0"}}
    assert set(scopes(text, {"": both}).values()) == {"runtime"}


@pytest.mark.parametrize("text", [lock1(**SHIPS_AND_TESTS), as_berry()], ids=["yarn1", "berry"])
def test_without_the_projects_package_json_nothing_is_known_of_what_ships(text):
    for manifests in ({}, {"other": BOTH}):
        assert set(scopes(text, manifests).values()) == {"unknown"}


@pytest.mark.parametrize("why, text, manifests", [
    ("an entry that nothing seen asks for", lock1(**SHIPS_AND_TESTS, **{"left@^5.0": ("5.0.0", {})}), {"": BOTH}),
    ("a range that nothing seen asks for", lock1(**{**SHIPS_AND_TESTS, "only@^4.0": ("4.4.0", {}), "test@^2.0, test@2": (
        "2.2.0", {"shared": "^3.0", "only": "^4.0"})}), {"": BOTH}),
    ("a workspace whose package.json was not seen", lock1(**SHIPS_AND_TESTS),
     {"": {**BOTH, "workspaces": ["packages/*"]}}),
    ("one of several patterns that match nothing", lock1(**SHIPS_AND_TESTS),
     {"": {**BOTH, "workspaces": {"packages": ["packages/*", "site"]}}, "packages/a": {"name": "a"}}),
    ("a dependency the lock file lacks", lock1(**SHIPS_AND_TESTS),
     {"": {**BOTH, "dependencies": {"web": "^1.0", "added": "^1.0"}}}),
    ("one that ships and requires what the lock file lacks", lock1(**{
        **SHIPS_AND_TESTS, "web@^1.0": ("1.1.0", {"shared": "^3.0", "gone": "^1.0"})}), {"": BOTH}),
], ids=lambda value: value if isinstance(value, str) and "\n" not in value else "")
def test_where_something_of_the_project_is_missing_nothing_is_called_for_development(why, text, manifests):
    found = scopes(text, manifests)
    assert {name: found[name] for name in SCOPES} == {
        name: "runtime" if scope == "runtime" else "unknown" for name, scope in SCOPES.items()}


def test_berry_names_its_workspaces_so_one_not_seen_is_missed():
    entries = {"web@npm:^1.0": ("1.1.0", {}), "test@npm:^2.0": ("2.2.0", {})}
    text = berry(entries, {".": ("shop", {"test": "npm:^2.0"}), "packages/a": ("a", {"web": "npm:^1.0", "test": "npm:^2.0"})})
    root = {"workspaces": ["packages/*"], "devDependencies": {"test": "^2.0"}}
    assert scopes(text, {"": root}) == {"web@1.1.0": "unknown", "test@2.2.0": "unknown"}
    assert scopes(text, {"": root, "packages/a": {"name": "a", "dependencies": {"web": "^1.0"}, "devDependencies": {
        "test": "^2.0"}}}) == {"web@1.1.0": "runtime", "test@2.2.0": "dev"}
    # A package.json that is no workspace of the project says nothing of it.
    assert scopes(text, {"": root, "packages/a": {"dependencies": {"web": "^1.0"}, "devDependencies": {"test": "^2.0"}},
                         "examples/b": {"dependencies": {"test": "^2.0"}}})["test@2.2.0"] == "dev"


def test_what_newer_yarn_adds_to_a_package_is_not_called_for_development():
    """It lists every workspace, and so all who can ask; but not what its packageExtensions, its own ones included,
    add to the requirements of a package. A range that nobody asks for tells that there is one."""
    text = as_berry(**{"added@^5.0": ("5.0.0", {"only": "^4.0"})})
    assert scopes(text, {"": BOTH}) == {**SCOPES, "added@5.0.0": "unknown", "only@4.4.0": "unknown"}
    # Nor is it by the name of another entry that installs the same.
    text = as_berry(**{"added@^5.0": ("5.0.0", {"alias": "alias-of-only"})}).replace(
        "npm:alias-of-only", "npm:only@^4.0") + ('\n"alias@npm:only@^4.0":\n  version: 4.4.0\n  resolution: "only@npm:4.4.0"\n')
    assert scopes(text, {"": BOTH})["only@4.4.0"] == "unknown"


@pytest.mark.parametrize("resolutions, scope", [
    ({"web/shared": "link:./none"}, "dev"), ({"web/shared": "3.9.0", "test/shared": "3.3.0"}, "dev"),
    # The range is not in the lock file: this web got what is set for it.
    ({"web@npm:1.1.0/shared": "3.9.0", "test/shared": "3.3.0"}, "dev"), ({"a/shared": "3.9.0", "b/shared": "3.3.0"}, "unknown")])
def test_what_a_resolution_for_one_package_sets_is_not_guessed(resolutions, scope):
    """Where it is not plain which version a package that ships got, none of them is called for development."""
    entries = {"web@npm:^1.0": ("1.1.0", {"shared": "npm:^3.0"}), "test@npm:^2.0": ("2.2.0", {"shared": "npm:3.3.0"}),
               "shared@npm:3.3.0": ("3.3.0", {"only": "npm:^4.0"}), "only@npm:^4.0": ("4.4.0", {})}
    text = berry(entries, {".": ("shop", {})})
    if "link:./none" in resolutions.values():
        text += ('\n"shared@link:./none::locator=shop%40workspace%3A.":\n  version: 0.0.0-use.local\n'
                 '  resolution: "shared@link:./none::locator=shop%40workspace%3A."\n')
    else:
        text += '\n"shared@npm:3.9.0":\n  version: 3.9.0\n  resolution: "shared@npm:3.9.0"\n'
    found = scopes(text, {"": {**BOTH, "resolutions": resolutions}})
    assert (found["web@1.1.0"], found["test@2.2.0"]) == ("runtime", "dev")
    assert {found["shared@3.3.0"], found["only@4.4.0"]} == {scope}


# As yarn 4.12 writes it for chalk 2.4.2 with "chalk/supports-color": "5.4.0", which that chalk is then installed with.
SET_FOR_ONE = {"web@npm:^1.0": ("1.1.0", {"shared": "npm:^3.0"}), "test@npm:^2.0": ("2.2.0", {"shared": "npm:^3.0"}),
               "shared@npm:^3.0": ("3.3.0", {"only": "npm:^4.0"}), "shared@npm:3.9.0": ("3.9.0", {}),
               "only@npm:^4.0": ("4.4.0", {})}


@pytest.mark.parametrize("key, range_got, value_got", [
    ("web/shared", "dev", "runtime"), ("@npm/web/shared", "runtime", "dev"), ("test/shared", "runtime", "dev"),
    # Whether it is for this version of the package, or this range, is not looked into.
    ("web@npm:1.1.0/shared", "unknown", "unknown"), ("web/shared@npm:^3.0", "unknown", "unknown")])
def test_a_resolution_for_one_package_leaves_the_range_to_the_others(key, range_got, value_got):
    manifest = {**BOTH, "devDependencies": {"test": "^2.0", "shared": "3.9.0"}, "resolutions": {key: "3.9.0"}}
    text = berry(SET_FOR_ONE, {".": ("shop", {"web": "npm:^1.0", "test": "npm:^2.0", "shared": "npm:3.9.0"})})
    found = scopes(text, {"": manifest})
    assert (found["shared@3.3.0"], found["shared@3.9.0"]) == (range_got, value_got)
    assert (found["web@1.1.0"], found["test@2.2.0"]) == ("runtime", "dev")


def test_a_resolution_for_one_package_leaves_what_the_project_requires_itself():
    text = berry({**SET_FOR_ONE, "shared@link:./none::locator=shop%40workspace%3A.": ("0.0.0-use.local", {})},
                 {".": ("shop", {"web": "npm:^1.0", "test": "npm:^2.0", "shared": "npm:3.9.0"})})
    manifest = {**BOTH, "dependencies": {"web": "^1.0", "shared": "3.9.0"}, "resolutions": {"test/shared": "link:./none"}}
    found = scopes(text, {"": manifest})
    assert (found["shared@3.9.0"], found["shared@3.3.0"]) == ("runtime", "runtime")
    # Unless it is for the project, or one of its workspaces, by name.
    found = scopes(text, {"": {**manifest, "name": "shop", "resolutions": {"shop/shared": "^3.0"}}})
    assert (found["shared@3.9.0"], found["shared@3.3.0"]) == ("unknown", "runtime")


@pytest.mark.parametrize("key", ["web/shared", "web/**/shared"])
def test_yarn_1_sets_a_resolution_by_the_way_to_the_package(key):
    """ "web/shared" is for the project's own web, and not for one that another package brings in."""
    text = lock1(**{"web@^1.0": ("1.1.0", {"shared": "^3.0"}), "test@^2.0": ("2.2.0", {"shared": "^3.0"}),
                    "shared@^3.0": ("3.3.0", {}), "shared@4.0.0": ("4.0.0", {})})
    manifest = {**BOTH, "devDependencies": {"test": "^2.0", "shared": "4.0.0"}, "resolutions": {key: "4.0.0"}}
    found = scopes(text, {"": manifest})
    assert found == {"web@1.1.0": "runtime", "test@2.2.0": "dev", "shared@3.3.0": "unknown", "shared@4.0.0": "unknown"}


@pytest.mark.parametrize("key", ["web/shared", "shared"])
def test_a_resolution_for_a_package_named_as_a_workspace_is_followed(key):
    entries = {name: entry for name, entry in SET_FOR_ONE.items() if name != "shared@npm:^3.0"}
    text = berry(entries, {".": ("shop", {}), "packages/shared": ("shared", {})})
    manifest = {"workspaces": ["packages/*"], "dependencies": {"web": "^1.0"}, "resolutions": {key: "3.9.0"},
                "devDependencies": {"shared": "3.9.0", "test": "^2.0", "only": "^4.0"}}
    found = scopes(text, {"": manifest, "packages/shared": {"name": "shared", "version": "1.0.0"}})
    assert (found["shared@3.9.0"], found["only@4.4.0"]) == ("runtime", "dev")


def test_what_brings_in_a_version_that_a_resolution_sets_for_one_package():
    text = berry(SET_FOR_ONE, {".": ("shop", {"web": "npm:^1.0", "test": "npm:^2.0"})}).encode()
    tree = npmtree.read("yarn.lock", text, {"": {**BOTH, "resolutions": {"web/shared": "3.9.0"}}})
    assert [n["package"] for n in npmtree.introduced(tree, "shared", "3.9.0")["required_by"]] == ["web@1.1.0"]
    assert [n["package"] for n in npmtree.introduced(tree, "shared", "3.3.0")["required_by"]] == ["test@2.2.0"]


def test_a_workspace_that_another_one_requires_is_the_projects_own():
    manifests = {"": {"workspaces": ["packages/*"], "devDependencies": {"test": "^2.0"}},
                 "packages/a": {"name": "a", "dependencies": {"b": "^1.0", "web": "^1.0"}}, "packages/b": {"name": "b"}}
    assert scopes(lock1(**SHIPS_AND_TESTS), manifests) == SCOPES
    text = as_berry().replace('"shop@workspace:.":', '"shop@workspace:.":', 1) + "\n" + berry({}, {
        "packages/a": ("a", {"b": "workspace:^", "web": "npm:^1.0"}), "packages/b": ("b", {})}).partition("\n\n")[2]
    manifests["packages/a"]["dependencies"]["b"] = "workspace:^"
    assert scopes(text, manifests) == SCOPES


def test_what_a_resolution_sets_is_followed_to_what_ships():
    entries = {**SHIPS_AND_TESTS, "shared@3.9.0, shared@^3.0": ("3.9.0", {})}
    del entries["shared@^3.0"]
    manifest = {"": {**BOTH, "resolutions": {"shared": "3.9.0"}}}
    wanted = {"web@1.1.0": "runtime", "shared@3.9.0": "runtime", "test@2.2.0": "dev", "only@4.4.0": "dev"}
    assert scopes(lock1(**entries), manifest) == wanted
    entries = {**SHIPS_AND_TESTS, "shared@npm:3.9.0": ("3.9.0", {})}
    del entries["shared@^3.0"]
    text = berry({k.replace("@^", "@npm:^"): (v, {n: f"npm:{s}" for n, s in needs.items()})
                  for k, (v, needs) in entries.items()}, {".": ("shop", {})})
    assert scopes(text, manifest) == wanted


PATCHED = """__metadata:
  version: 8

"lib@npm:1.0.0":
  version: 1.0.0
  resolution: "lib@npm:1.0.0"
  dependencies:
    deep: "npm:^1.0"

"lib@patch:lib@npm%3A1.0.0#~/.yarn/patches/lib-npm-1.0.0-aa.patch":
  version: 1.0.0
  resolution: "lib@patch:lib@npm%3A1.0.0#~/.yarn/patches/lib-npm-1.0.0-aa.patch::version=1.0.0&hash=bb"
  dependencies:
    deep: "npm:^1.0"

"deep@npm:^1.0":
  version: 1.5.0
  resolution: "deep@npm:1.5.0"

"typescript@npm:^5.0":
  version: 5.9.0
  resolution: "typescript@npm:5.9.0"

"typescript@patch:typescript@npm%3A^5.0#optional!builtin<compat/typescript>":
  version: 5.9.0
  resolution: "typescript@patch:typescript@npm%3A5.9.0#optional!builtin<compat/typescript>::version=5.9.0&hash=cc"

"shop@workspace:.":
  version: 0.0.0-use.local
  resolution: "shop@workspace:."
  dependencies:
    lib: "patch:lib@npm%3A1.0.0#~/.yarn/patches/lib-npm-1.0.0-aa.patch"
    typescript: "npm:^5.0"
"""
PATCHING = {"": {"dependencies": {"lib": "patch:lib@npm%3A1.0.0#~/.yarn/patches/lib-npm-1.0.0-aa.patch"},
                 "devDependencies": {"typescript": "^5.0"}}}


def test_a_patched_package_is_the_one_it_patches():
    assert scopes(PATCHED, PATCHING) == {"lib@1.0.0": "runtime", "deep@1.5.0": "runtime", "typescript@5.9.0": "dev"}
    for_tests = {"": {"devDependencies": {**PATCHING[""]["dependencies"], "typescript": "^5.0"}}}
    assert set(scopes(PATCHED, for_tests).values()) == {"dev"}
    assert introduced("yarn.lock", PATCHED, "lib", "1.0.0", manifests=PATCHING)["direct"] is True
    found = introduced("yarn.lock", PATCHED, "deep", "1.5.0", manifests=PATCHING)
    assert [p["path"] for p in found["paths"]] == [["lib@1.0.0", "deep@1.5.0"]]


@pytest.mark.parametrize("text, stated", [("""# yarn lockfile v1


deep@^1.0:
  version "1.5.0"

"lib@https://github.com/shop/lib.git#v1":
  version "1.0.0"
  resolved "https://github.com/shop/lib.git#0123456789012345678901234567890123456789"
  dependencies:
    deep "^1.0"
""", "https://github.com/shop/lib.git#v1"), ("""__metadata:
  version: 8

"deep@npm:^1.0":
  version: 1.5.0
  resolution: "deep@npm:1.5.0"

"lib@file:./lib::locator=shop%40workspace%3A.":
  version: 1.0.0
  resolution: "lib@file:./lib#./lib::hash=9797c2&locator=shop%40workspace%3A."
  dependencies:
    deep: "npm:^1.0"

"shop@workspace:.":
  version: 0.0.0-use.local
  resolution: "shop@workspace:."
  dependencies:
    lib: "file:./lib"
""", "file:./lib")], ids=["yarn1-repository", "berry-folder"])
def test_a_package_from_elsewhere_leads_on_to_what_it_requires(text, stated):
    for kind, scope in (("dependencies", "runtime"), ("devDependencies", "dev")):
        assert scopes(text, {"": {kind: {"lib": stated}}})["deep@1.5.0"] == scope
    found = introduced("yarn.lock", text, "deep", "1.5.0", manifests={"": {"dependencies": {"lib": stated}}})
    assert [p["path"] for p in found["paths"]] == [["lib@1.0.0", "deep@1.5.0"]]


def test_a_scan_tells_what_of_a_yarn_project_is_for_development(tmp_path):
    result = scanned(tmp_path, {"yarn.lock": YARN, "package.json": MANIFEST})
    assert {c["name"]: c["scope"] for c in result["components"]}["tool"] == "dev"
    assert {c["scope"] for c in result["components"] if c["name"] in ("express", "qs")} == {"runtime"}
    # One lock file's saying is not another's.
    result = scanned(tmp_path / "2", {"a/yarn.lock": YARN, "a/package.json": MANIFEST, "b/yarn.lock": YARN})
    assert {c["name"]: c["scope"] for c in result["components"]}["tool"] == "unknown"


@pytest.mark.parametrize("damaged", ['{"dependencies": {"tool"', "[]"])
def test_a_workspace_whose_package_json_cannot_be_read_leaves_development_open(tmp_path, damaged):
    files = {"yarn.lock": YARN, "package.json": {**MANIFEST, "workspaces": ["packages/*"]}, "packages/a/package.json": {"name": "a"}}
    result = scanned(tmp_path / "1", {**files, "packages/b/package.json": {"name": "b"}, "examples/c/package.json": damaged})
    assert {c["name"]: c["scope"] for c in result["components"]}["tool"] == "dev"
    result = scanned(tmp_path / "2", {**files, "packages/b/package.json": damaged})
    assert {c["name"]: c["scope"] for c in result["components"]}["tool"] == "unknown"


@pytest.mark.parametrize("text, manifests", [
    ("", {"": BOTH}), ("a b c\n    d\n", {"": BOTH}), (lock1(**SHIPS_AND_TESTS), {"": []}),
    (lock1(**SHIPS_AND_TESTS), {"": {"dependencies": 3, "devDependencies": ["test"], "workspaces": 7}})])
def test_a_damaged_yarn_project_calls_nothing_for_development(text, manifests):
    assert "dev" not in scopes(text, manifests).values()
