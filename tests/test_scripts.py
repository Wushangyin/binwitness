"""Copied JavaScript files: which are looked up, and when a hash-index hit names a version."""
import base64
import gzip
import hashlib
import json

import pytest

from binwitness import banners, staticjs
from binwitness.gate import _not_looked_at
from binwitness.net import Net
from binwitness.npm_names import NPM_NAMES
from binwitness.output import gaps, render_summary
from binwitness.scan import Options, _NpmProjects, scan

from helpers import ScriptedTransport, make_image, make_tar, make_zip
from test_not_read import asar

# Minified: one long line, the way published dist files look.
POLYFILL = ("!function(){" + "var a=1;" * 200 + "}();").encode()
JQUERY = ("/*! jQuery v3.6.0 | (c) OpenJS Foundation */\n!function(e){" + "e.x=1;" * 200 + "}();").encode()
# The same without a word of what it is.
PLAIN_JQUERY = JQUERY.partition(b"\n")[2]
OLDER_JQUERY = JQUERY.replace(b"e.x=1", b"e.y=1")
NEWER_JQUERY = JQUERY.replace(b"e.x=1", b"e.z=1")
BUNDLE = ("(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{" + "1:function(){}," * 100 + "}]);").encode()
MINIFIED_UNKNOWN = ("!function(){" + "var b=2;" * 200 + "}();").encode()
OWN_SOURCE = "".join(f"export function step{i}(value) {{\n  return value + {i};\n}}\n" for i in range(40)).encode()
WEBPACK_CONFIG = ("/*! build */\nmodule.exports = {\n" + "".join(f"  key{i}: {i},\n" for i in range(120))
                  + "};\n").encode()
VENDORED_OWN = OWN_SOURCE + b"\n// copy"


def b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def release(*files: bytes) -> dict:
    return {"files": [{"name": f"/dist/file{i}.js", "hash": b64(data)} for i, data in enumerate(files)]}


def hash_hit(data: bytes, name: str, version: str) -> tuple[str, dict]:
    return f"/lookup/hash/{hashlib.sha256(data).hexdigest()}", {"type": "npm", "name": name, "version": version,
                                                                 "file": "/dist/file0.js"}


def versions(*listed: str) -> dict:
    return {"versions": {v: {} for v in listed}}


ROUTES = dict([
    hash_hit(POLYFILL, "next", "15.0.2"),
    hash_hit(JQUERY, "jquery", "3.6.0"),
    hash_hit(PLAIN_JQUERY, "jquery", "3.6.0"),
    ("/lookup/hash/", None),
    # The polyfill is the same file in three releases in a row; jQuery's file is its release's own.
    ("/packages/npm/next@15.0.1?", release(POLYFILL)),
    ("/packages/npm/next@15.0.2?", release(POLYFILL)),
    ("/packages/npm/next@15.0.3?", release(POLYFILL)),
    ("/packages/npm/next@15.3.0?", release(POLYFILL)),
    ("/packages/npm/next@14.2.0?", release(b"other")),
    ("/packages/npm/jquery@3.5.1?", release(OLDER_JQUERY)),
    ("/packages/npm/jquery@3.6.0?", {"files": [*release(JQUERY, PLAIN_JQUERY)["files"], {"name": "/dist/jquery.js", "hash": b64(JQUERY)}]}),
    ("/packages/npm/jquery@3.6.1?", release(NEWER_JQUERY)),
    ("registry.npmjs.org/next", versions("14.2.0", "15.0.1", "15.0.2", "15.0.3", "15.3.0", "15.4.0-canary.1")),
    ("registry.npmjs.org/jquery", versions("3.5.1", "3.6.0", "3.6.1", "3.6.1-rc.1")),
])


def scan_tree(tmp_path, files: dict[str, bytes], routes=None):
    for name, data in files.items():
        target = tmp_path / "app" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    transport = ScriptedTransport(routes or ROUTES)
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    result = scan([tmp_path / "app"], net, Options(licenses=False, vulnerabilities=False), log=lambda m: None)
    return result, transport


def named(result):
    return {(c["name"], c["version"]) for c in result["components"]}


def test_a_file_that_several_releases_in_a_row_hold_gets_no_version(tmp_path):
    result, _ = scan_tree(tmp_path, {"static/js/polyfill.js": POLYFILL})
    assert named(result) == set()
    assert result["scripts_without_version"] == [{
        "package": "next", "file": "/dist/file0.js", "same_file_in": ["15.0.1", "15.0.2", "15.0.3"],
        "reason": "releases next to each other hold this exact file", "locations": ["app/static/js/polyfill.js"]}]
    assert result["summary"]["scripts"]["version_not_determined"] == 1
    assert "scripts      version not determined 1" in render_summary(result)


def test_a_file_only_its_own_release_holds_is_pinned_to_it(tmp_path):
    result, _ = scan_tree(tmp_path, {"static/js/jquery.min.js": JQUERY})
    assert named(result) == {("jquery", "3.6.0")}
    [component] = result["components"]
    assert component["confidence"] == "exact"
    assert "neighbouring releases hold a different file" in component["evidence"][0]["method"]


def test_the_version_a_lockfile_declares_takes_the_file(tmp_path):
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"},
                                                          "node_modules/next": {"version": "15.3.0"}}}).encode()
    result, _ = scan_tree(tmp_path, {"package-lock.json": lock, "static/js/polyfill.js": POLYFILL})
    assert named(result) == {("next", "15.3.0")}
    [component] = result["components"]
    assert sorted(component["locations"]) == ["app/package-lock.json", "app/static/js/polyfill.js"]
    assert result["scripts_without_version"] == []


def test_a_lockfile_outside_an_archive_says_nothing_of_the_scripts_in_it(tmp_path):
    def lock(version):
        return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/next": {"version": version}}}).encode()
    result, _ = scan_tree(tmp_path, {"package-lock.json": lock("15.0.1"), "web.zip": make_zip(
        {"package-lock.json": lock("15.0.2"), "static/polyfill.js": POLYFILL})})
    assert {c["version"]: c["locations"] for c in result["components"]} == {
        "15.0.1": ["app/package-lock.json"], "15.0.2": ["app/web.zip!/package-lock.json", "app/web.zip!/static/polyfill.js"]}


def test_a_project_is_not_taken_for_another_release_of_itself(tmp_path):
    """uptime-kuma 1.21.0, which npm never had, holds a file that uptime-kuma 2.0.0-dev.0 on npm holds as well."""
    def of(place, project: bytes):
        result, _ = scan_tree(tmp_path / place, {"tool/package.json": project, "tool/extra/close.js": PLAIN_JQUERY,
                                                 "tool/extra/polyfill.js": POLYFILL})
        return named(result), result["project_scripts"], [s["package"] for s in result["scripts_without_version"]]
    own = ["app/tool/extra/close.js"]
    assert of("own", b'{"name": "jquery", "version": "1.21.0"}') == (set(), own, ["next"])
    assert of("next", b'{"name": "next", "version": "99.0.0"}') == ({("jquery", "3.6.0")}, ["app/tool/extra/polyfill.js"], [])
    # A copied library: the release it says it is, one that npm has though the file is another's, one somebody changed.
    for number, version in enumerate(("3.6.0", "3.5.1", "3.6.0-acme.1")):
        project = json.dumps({"name": "jquery", "version": version}).encode()
        assert of(f"copy{number}", project) == ({("jquery", "3.6.0")}, [], ["next"]), version
    # Nothing is known of a project that does not say its version, or cannot be read; another project's says nothing.
    for number, project in enumerate((b'{"name": "jquery"}', b'{"name": "jquery", "version": 7}', b"[]", b"{", b'{"name": "x", "version": "1.21.0"}')):
        assert of(f"unknown{number}", project)[0] == {("jquery", "3.6.0")}, project


def test_the_package_json_of_an_unpacked_package_tells_the_version_of_its_scripts(tmp_path):
    """/opt/yarn-v1.22.19 of the Node.js images: no node_modules, no lock file, and files that many releases have."""
    def of(place, version, name="next"):
        result, transport = scan_tree(tmp_path / place, {
            "opt/tool/package.json": json.dumps({"name": name, "version": version}).encode(), "opt/tool/lib/polyfill.js": POLYFILL})
        asked = {url.partition("/npm/")[2].partition("?")[0] for _, url, _ in transport.calls if "/packages/npm/" in url}
        return named(result), [s["package"] for s in result["scripts_without_version"]], result["project_scripts"], asked
    assert of("stated", "15.0.3") == ({("next", "15.0.3")}, [], [], {"next@15.0.3"})
    neighbours = {"next@15.0.1", "next@15.0.3"}
    assert of("changed", "14.2.0") == (set(), ["next"], [], {"next@14.2.0"} | neighbours)
    # A version that npm does not have is the project's own business.
    assert of("own", "15.0.3-acme.1") == (set(), ["next"], [], neighbours)
    # That of a project of another name says nothing about it.
    assert of("other", "15.0.3", "shop") == (set(), ["next"], [], neighbours)


@pytest.mark.parametrize("files, own", [
    # A demo or a wrapper named like the library, with a version of its own: the library in it says its release.
    ({"public/jquery.js": JQUERY}, []), ({"public/jquery-3.6.0.min.js": PLAIN_JQUERY}, []),
    ({"public/jquery-3.6.0.js": PLAIN_JQUERY, "public/close.js": PLAIN_JQUERY}, ["app/public/close.js"]),
    # That is another number.
    ({"public/jquery-13.6.0.js": PLAIN_JQUERY}, ["app/public/jquery-13.6.0.js"]), ({"public/jquery-3.6.01.js": PLAIN_JQUERY}, ["app/public/jquery-3.6.01.js"])])
def test_a_library_that_says_its_release_is_not_a_file_of_the_project_named_like_it(tmp_path, files, own):
    result, _ = scan_tree(tmp_path, {"package.json": b'{"name": "jquery", "version": "0.0.1-demo", "private": true}', **files})
    assert (sorted(at for c in result["components"] for at in c["locations"]), result["project_scripts"]) == (
        sorted({f"app/{at}" for at in files} - set(own)), own)


def test_the_nearest_package_json_says_whose_a_script_is(tmp_path):
    jquery = b'{"name": "jquery", "version": "1.21.0"}'
    result, _ = scan_tree(tmp_path / "a", {"package.json": jquery, "web/package.json": b'{"name": "web", "version": "1.0.0"}',
                                           "web/static/jquery.js": PLAIN_JQUERY})
    assert named(result) == {("jquery", "3.6.0")}
    # The same file twice, of which one is in the project: the other is a copy that somebody put there.
    result, _ = scan_tree(tmp_path / "b", {"tool/package.json": jquery, "tool/a/jquery.js": PLAIN_JQUERY, "web/jquery.js": PLAIN_JQUERY})
    [component] = result["components"]
    assert (component["locations"], result["project_scripts"]) == (["app/web/jquery.js"], ["app/tool/a/jquery.js"])
    assert result["summary"]["scripts"]["matched"] == 1
    # A lock file beside it that has the release changes nothing about the project's own file.
    lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/jquery": {"version": "3.6.0"}}}).encode()
    result, _ = scan_tree(tmp_path / "d", {"tool/package.json": jquery, "tool/a/jquery.js": PLAIN_JQUERY, "web/package-lock.json": lock})
    assert [c["locations"] for c in result["components"]] == [["app/web/package-lock.json"]]
    assert result["project_scripts"] == ["app/tool/a/jquery.js"]
    # Where an archive ends, so does what is around it.
    result, _ = scan_tree(tmp_path / "c", {"package.json": jquery, "theme.zip": make_zip({"static/jquery.js": PLAIN_JQUERY})})
    assert named(result) == {("jquery", "3.6.0")}


def test_what_is_around_a_file_ends_at_the_top():
    projects = _NpmProjects()
    assert projects.around("/srv/app/x.js") is projects.around("x.js") is projects.around("a/x.js") is None


def test_project_sources_and_build_configs_are_not_looked_up(tmp_path):
    # Anywhere else, and under a source directory with a library's marks, a file is looked up.
    umd = b"(function (global, factory) {\n" + OWN_SOURCE
    result, transport = scan_tree(tmp_path, {"src/main.js": OWN_SOURCE, "webpack.config.js": WEBPACK_CONFIG,
                                             "src/lib/copied.js": VENDORED_OWN, "web/plain.js": OWN_SOURCE + b"//",
                                             "src/umd.js": umd})
    looked_up = {url.rsplit("/", 1)[1] for _, url, _ in transport.calls if "/lookup/hash/" in url}
    assert looked_up == {hashlib.sha256(data).hexdigest() for data in (VENDORED_OWN, OWN_SOURCE + b"//", umd)}
    assert result["project_scripts"] == ["app/src/main.js", "app/webpack.config.js"]
    assert result["summary"]["scripts"]["project_files_not_looked_up"] == 2


def test_the_scripts_that_others_may_be_packed_into_are_listed_with_what_they_hold(tmp_path):
    """For compare: what is in them is not known. A bundler leaves its marks anywhere in a file, or none but long lines."""
    lines = b"// a line of a license, as there are many\n" * 200
    packed = {
        "dist/main.js": b"/*! For license information please see main.js.LICENSE.txt */\n(()=>{var e={543:function(e,t,n){" + b"var a=1;" * 200 + b"}}})();",
        "dist/dev.js": lines + b"var __webpack_modules__ = ({\n",
        "dist/webpack.js": b"/******/ (() => { // webpackBootstrap\n" + lines,
        "dist/esbuild.js": b'"use strict";\n(() => {\n  var __create = Object.create;\n  var __commonJS = (cb, mod) => function __require() {};\n' + lines,
        # Of modules alone it leaves no more than the names of the files, and rollup what it gives those of Node.
        "dist/modules.js": lines + b"\n// node_modules/lodash-es/_freeGlobal.js\nvar freeGlobal = 1;\n",
        "dist/iife.js": b'"use strict";\n(() => {\n  // ../../node_modules/left-pad/index.js\n' + lines,
        "dist/rollup.js": lines + b"function getDefaultExportFromCjs (x) {\n",
        "dist/browserify.js": lines + b"({1:[function(require,module,exports){\n",
        "dist/app.js": BUNDLE, "js/chart.min.js": MINIFIED_UNKNOWN,
        # Where a copy of a library is told by what it says of itself, that is what is at the top of the file.
        "js/vendor.js": JQUERY + b"\n/*! Bootstrap v5.1.3 (https://getbootstrap.com/) */\n" + MINIFIED_UNKNOWN,
        "js/all.js": JQUERY + b"\n" + BUNDLE}
    others = {"js/jquery.min.js": JQUERY, "js/jquery-patched.js": JQUERY + b"\n// patched", "js/own.js": OWN_SOURCE, "src/main.js": OWN_SOURCE + b"//",
              "js/plain.js": PLAIN_JQUERY}
    result, _ = scan_tree(tmp_path, packed | others)
    assert result["packed_scripts"] == {f"app/{at}": hashlib.sha256(data).hexdigest() for at, data in sorted(packed.items())}
    assert named(result) == {("jquery", "3.6.0")}
    assert set(result["bundled_scripts"]) == {"app/dist/webpack.js", "app/dist/esbuild.js", "app/dist/app.js", "app/dist/dev.js", "app/dist/browserify.js",
                                              "app/dist/modules.js", "app/dist/iife.js", "app/dist/rollup.js"}


LOCK_OF_WEB = json.dumps({"name": "web", "lockfileVersion": 3, "packages": {
    "": {"name": "web", "dependencies": {"left": "1.0.0"}}, "node_modules/left": {"version": "1.0.0"}}}).encode()


@pytest.mark.parametrize("files, told", [
    ({"dist/app.js": BUNDLE}, ["app/dist/app.js"]),
    ({"dist/app.js": BUNDLE, "dist/chart.min.js": MINIFIED_UNKNOWN, "dist/own.js": OWN_SOURCE, "js/jquery.min.js": JQUERY},
     ["app/dist/app.js", "app/dist/chart.min.js"]),
    # What a lock file above them says of the project, they are made of; another one's says nothing.
    ({"web/dist/app.js": BUNDLE, "web/package-lock.json": LOCK_OF_WEB}, []), ({"app.js": BUNDLE, "package-lock.json": LOCK_OF_WEB}, []),
    ({"portal/app.js": BUNDLE, "web/package-lock.json": LOCK_OF_WEB}, ["app/portal/app.js"])])
def test_every_output_names_the_packed_scripts_that_nothing_tells_the_contents_of(tmp_path, files, told):
    """A front end that came as it was built looks like one without a finding."""
    result, _ = scan_tree(tmp_path, files)
    said = [text for text in gaps(result) if "packed script" in text]
    assert said == ([f"{len(told)} packed script{'' if len(told) == 1 else 's'} whose contents are not known: {', '.join(told)}"] if told else [])
    assert [text for text in _not_looked_at(result) if "packed script" in text] == said
    # A plugin of Grafana's is one minified file: "0 distinct" vulnerabilities, and "unmatched 1" was all that was said.
    in_short = [text.replace(", app/dist/chart.min.js", " and 1 more") for text in said]
    assert [line for line in render_summary(result).splitlines() if "packed script" in line] == [
        f"NOT KNOWN    {text} (see packed_scripts in binwitness.json)" for text in in_short]


MANIFEST = b'{"name": "left-pad", "version": "1.3.0"}'
IN_CONTAINERS = {
    "folder": lambda files: files,
    "zip": lambda files: {"web.zip": make_zip(files)},
    "tar": lambda files: {"web.tar": make_tar(files)},
    "asar": lambda files: {"app.asar": asar(files)},
    "wheel": lambda files: {"shop_ui-1.0-py3-none-any.whl": make_zip({f"shop_ui/{name}": data for name, data in files.items()})},
    "image": lambda files: {"image.tar": make_image([files])},
    "Spring Boot": lambda files: {"shop.jar": make_zip({
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nSpring-Boot-Version: 3.2.0\r\n\r\n", "BOOT-INF/classes/shop/Shop.class": b"\xca\xfe\xba\xbe",
        **{f"BOOT-INF/classes/static/{name}": data for name, data in files.items()}})},
}


@pytest.mark.parametrize("packed", IN_CONTAINERS.values(), ids=IN_CONTAINERS)
@pytest.mark.parametrize("at", ["node_modules/jquery/dist", "node_modules/@acme/shop/node_modules/jquery/dist",
                                "node_modules/.pnpm/jquery@3.6.0/node_modules/jquery/dist"])
def test_the_scripts_of_packages_that_were_delivered_without_their_package_json_are_looked_up(tmp_path, packed, at):
    """Matomo takes every package.json out of the node_modules it publishes: twenty packages were there and none was named."""
    result, _ = scan_tree(tmp_path, packed({
        f"{at}/jquery.js": JQUERY, f"{at}/own.js": MINIFIED_UNKNOWN, "node_modules/.bin/tool.js": OLDER_JQUERY,
        "node_modules/.cache/x/1.js": OLDER_JQUERY, "node_modules/left-pad/package.json": MANIFEST,
        "node_modules/left-pad/index.js": OLDER_JQUERY, "node_modules/left-pad/dist/more/a.js": OLDER_JQUERY,
        "node_modules/left-pad/node_modules/jquery/jquery.js": OLDER_JQUERY}))
    assert {c["purl"]: len(c["locations"]) for c in result["components"]} == {"pkg:npm/jquery@3.6.0": 1, "pkg:npm/left-pad@1.3.0": 1}
    assert [at.rpartition("/")[2] for at in result["unmatched_scripts"]] == ["own.js"]


def test_the_sources_of_a_package_are_looked_up_where_nothing_else_tells_it_and_its_tests_never(tmp_path):
    """Yarn 1 keeps the archive of a package beside it, in a node_modules: 80 test files in an image of Umami were looked up,
    and four packages listed that had the same file somewhere. Of qs 6.7.0 a test file is that of 6.8.0."""
    kept = {name: OWN_SOURCE + name.encode() for name in ("src", "test", "archive")}
    result, transport = scan_tree(tmp_path, {
        "node_modules/qs/src/parse.js": kept["src"], "node_modules/qs/test/utils.js": kept["test"],
        "node_modules/left-pad/package.json": MANIFEST, "node_modules/left-pad/.yarn-tarball.tgz": gzip.compress(make_tar({
            "package/package.json": MANIFEST, "package/test/index.js": kept["archive"], "package/src/index.js": kept["archive"]}))})
    asked = {url.rsplit("/", 1)[1] for _, url, _ in transport.calls if "/lookup/hash/" in url}
    assert [name for name, data in kept.items() if hashlib.sha256(data).hexdigest() in asked] == ["src"]
    assert result["project_scripts"] == ["app/node_modules/left-pad/.yarn-tarball.tgz!/package/src/index.js",
                                         "app/node_modules/left-pad/.yarn-tarball.tgz!/package/test/index.js",
                                         "app/node_modules/qs/test/utils.js"]


def test_bundler_output_is_told_apart_from_an_unknown_library(tmp_path):
    result, _ = scan_tree(tmp_path, {"static/js/app.js": BUNDLE, "static/js/chart.min.js": MINIFIED_UNKNOWN,
                                     "static/js/main.3f2a1b9c.js": MINIFIED_UNKNOWN + b";"})
    assert result["bundled_scripts"] == ["app/static/js/app.js", "app/static/js/main.3f2a1b9c.js"]
    assert result["unmatched_scripts"] == ["app/static/js/chart.min.js"]
    assert "scripts      bundles 2 (not known in full what is packed into them), unmatched 1" in render_summary(result)


# ---- what leaves the machine ----

BODY = "!function(){" + "var c=3;" * 200 + "}();"
OF_THE_PROJECT = {
    "js/portal.js": "/*! Qzvbank Portal v2.7.31 */\n",
    "js/portal.min.js": "/*! qzvbank-portal v2.7.31 | (c) Qzvbank */",
    "js/core.js": "/*! @qzvbank/core v2.7.31 */\n",
    "js/audit.js": "/** @license qzvbank.audit.js 2.7.31 */\n",
    "js/one.js": "/** qzvbank_one 2.7.31-qzv.4 */\n",
    "js/two.js": "/* a line of its own */\n/*! qzvbank/two v2.7.31 */\n",
    "js/loan.js": "/*!\n * Qzvbank Loan Portal v2.7.31\n * https://github.com/qzvbank/qzv-loan\n * Copyright (c) 2020 Qzvbank\n */\n",
    "js/tags.js": "/**\n * @name qzvtags\n * @version 2.7.31\n * @license MIT\n */\n",
    "js/qzvgrid-2.7.31.js": "/*! MIT v2.7.31 */\n",
    "js/qzvform.js": "/* Copyright (c) 2020 */\n",
    "js/dialog.js": "/*!\n * jQuery UI Qzvdialog 2.7.31\n * Copyright (c) 2020\n */\n",
    "js/tooltip.js": "// Qzvbank Tooltip 2.7.31\n// Released under the MIT license\n",
    "webjars/qzvui/2.7.31/main.js": "/*! MIT */\n",
    "webjars/qzvbank__menu/2.7.31/menu.js": "",
    "bower_components/qzvmap/map.js": "/*! MIT */\n",
    "node_modules/@qzvbank/chart/dist/chart.js": "/*! chart v2.7.31 | MIT */\n",
    "vendor/qzvtable/table.js": "/*! Qzvtable for jQuery v2.7.31 | MIT */\n",
}


def _sent(transport) -> str:
    return "\n".join(f"{method} {url} {(body or b'').decode()}" for method, url, body in transport.calls).lower()


@pytest.mark.parametrize("answer", [
    None, {"type": "npm", "name": "jquery", "version": "3.6.0", "file": "/dist/file0.js"},
    {"type": "gh", "name": "someone/jquery", "version": "v3.6.0", "file": "/dist/jquery.js"}, {"type": "gh", "name": "someone/site", "version": "main", "file": "/a.js"}])
@pytest.mark.parametrize("ends", ["\n", "\r\n"])
def test_what_a_script_of_the_project_says_of_itself_is_told_to_nobody(tmp_path, answer, ends):
    """Whatever the index knows of the file."""
    files = {name: f"{head}{BODY}//{number}\n" for number, (name, head) in enumerate(OF_THE_PROJECT.items())}
    for name, text in {**files, "package.json": '{"name": "@qzvbank/portal", "version": "2.7.31"}'}.items():
        (tmp_path / "app" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / name).write_bytes(text.replace("\n", ends).encode())
    transport = ScriptedTransport({"/lookup/hash/": answer, **ROUTES})
    scan([tmp_path / "app"], Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None), Options(), log=lambda m: None)
    sent = _sent(transport)
    assert sent.count("/lookup/hash/") == len(OF_THE_PROJECT) * len(ends)
    assert "qzv" not in sent and "2.7.31" not in sent


def test_a_version_of_the_project_s_own_is_told_to_nobody_under_a_public_name(tmp_path):
    files = {"js/a.js": f"/*! jQuery v3.6.0-qzv.4 */\n{BODY}".encode(), "js/b.js": f"/*! jquery 2.7.31 */\n{BODY}".encode(), "js/jquery.js": JQUERY}
    result, transport = scan_tree(tmp_path, files)
    sent = _sent(transport)
    assert "registry.npmjs.org/jquery" in sent and "jquery@3.5.1?" in sent
    assert "qzv" not in sent and "2.7.31" not in sent
    assert named(result) == {("jquery", "3.6.0")}


def test_a_version_that_a_lock_file_states_is_asked_for_only_if_npm_has_it(tmp_path):
    lock = b'jquery@^3.6.0:\n  version "3.6.0-qzv.4"\n'
    result, transport = scan_tree(tmp_path, {"yarn.lock": lock, "js/jquery.js": JQUERY})
    assert "qzv" not in _sent(transport)
    assert ("jquery", "3.6.0") in named(result)


def test_a_library_that_somebody_changed_is_known_by_what_it_says(tmp_path):
    changed = f"/*! jQuery v3.5.1 */\n{BODY}".encode()
    released = {"files": [{"name": "/dist/jquery.js", "hash": b64(OLDER_JQUERY)}]}
    result, transport = scan_tree(tmp_path, {"js/jquery.js": changed}, {**ROUTES, "/packages/npm/jquery@3.5.1?": released})
    [component] = result["components"]
    assert (component["name"], component["version"], component["confidence"]) == ("jquery", "3.5.1", "declared")
    assert "jquery@3.5.1?" in _sent(transport)


@pytest.mark.parametrize("known", [False, True], ids=["changed", "as in another package"])
def test_a_release_that_npm_never_had_is_known_by_the_script_and_asked_for_nowhere(tmp_path, known):
    """jQuery 1.8.0, whose minified file says v@1.8.0."""
    data = b"/*! jQuery v@1.8.0 jquery.com | jquery.org/license */\n(function(a){p.fn=p.prototype={constructor:p,selector:\"\"," \
           b"jquery:\"1.8.0\",length:0},p.fn.init.prototype=p.fn})(window);" + b"var filler;" * 100
    of_another = {"type": "npm", "name": "api-client", "version": "2.1.9", "file": "/lib/jquery-1.8.0.min.js"}
    advisory = {"id": "GHSA-qzv1-qzv1-qzv1", "summary": "XSS", "affected": [{"package": {"ecosystem": "npm", "name": "jquery"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.0"}]}]}]}
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "jquery-1.8.0.min.js").write_bytes(data)
    transport = ScriptedTransport({**ROUTES, "/lookup/hash/": of_another if known else None, "/v1/vulns/": advisory,
                                   "/v1/querybatch": {"results": [{"vulns": [{"id": advisory["id"]}]}]}})
    result = scan([tmp_path / "app"], Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None), Options(licenses=False, upgrades=False),
                  log=lambda m: None)
    [library] = [item for item in result["components"] if item["name"] == "jquery"]
    assert (library["version"], library["confidence"]) == ("1.8.0", "declared") and "npm has no such version" in library["evidence"][0]["method"]
    assert library["purl"] in result["vulnerabilities"][advisory["id"]]["affects"] and not result["unmatched_scripts"]
    assert not any("jquery@1.8.0" in url for _, url, _ in transport.calls)


def test_only_names_of_published_packages_are_in_the_list():
    assert {"jquery", "jquery-ui", "bootstrap", "chalk", "@babel/core", "masonry-layout", "layui", "vue"} <= NPM_NAMES
    # Of these npm has nothing but what took the name to do harm.
    assert not {"lodash.js", "jquery-tools", "prettyphoto"} & NPM_NAMES
    assert all(name == name.lower() and " " not in name for name in NPM_NAMES)
    assert {name.lower() for names in (banners._ON_NPM, banners._ALSO_ON_NPM) for name in names.values()} <= NPM_NAMES


@pytest.mark.parametrize("hit, asked_for, never", [
    ({"type": "npm", "name": "qzv-theme", "version": "1.0.0", "file": "/node_modules/qzv-inner/dist/x.js"}, {"qzv-theme", "qzv-inner"}, {"x", "dist"}),
    ({"type": "gh", "name": "qzvbank/qzv-loan", "version": "v2.7.31", "file": "/x.js"}, set(), {"qzv-loan", "qzvbank/qzv-loan"})])
def test_a_package_that_the_index_names_is_public(tmp_path, hit, asked_for, never):
    listed = {"name": "x", "versions": {"2.0.0": {}}}
    transport = ScriptedTransport({"/lookup/hash/": hit, "registry.npmjs.org/": listed, "/packages/npm/": {"files": []}})
    releases = staticjs.Releases(Net(cache_dir=tmp_path, transport=transport, sleep=lambda seconds: None))
    for name in asked_for | never:      # an answer before the index has named it is none for good
        assert releases.versions(name) == [] and releases.files(name, "2.0.0") is None
    assert not transport.calls
    releases.hit(b"x" * 32)
    for name in asked_for:
        assert releases.versions(name) == ["2.0.0"] and releases.files(name, "2.0.0") == {}
    for name in never:
        assert releases.versions(name) == [] and releases.files(name, "2.0.0") is None
    # The release that the index names is there, whatever npm lists; and npm writes some names with capitals.
    assert (releases.files("qzv-theme", "1.0.0") == {}) == (hit["type"] == "npm")
    assert releases.versions("jQuery-QueryBuilder") == ["2.0.0"]
