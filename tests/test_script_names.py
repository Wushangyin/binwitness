"""Whose a copied script is: by the path it lies in, by its text with other line ends, and by what it says of itself."""
import hashlib
import json
import time

import pytest

from binwitness import banners, staticjs, uncovered
from binwitness.mcp_server import Config, Service
from binwitness.net import Net
from binwitness.output import render_summary, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport
from test_scripts import b64, versions
from test_traces import PURIFY, bundle

BODY = "".join(f"  function part{i}(value) {{ return value + {i}; }}\n" for i in range(60))


class _Every:
    def __contains__(self, name):
        return True


@pytest.fixture(autouse=True)
def every_name_is_public(monkeypatch):
    """The packages here are made up. That a name nobody knows is not asked for is in test_scripts.py."""
    monkeypatch.setattr(staticjs, "NPM_NAMES", _Every())


def script(banner: str, letter: str = "a") -> bytes:
    return f"{banner}\n(function () {{\n{BODY.replace('part', letter)}}})();\n".encode()


GRID = script("/*! Acme Grid v2.1.0 | MIT */")
SLIDER = script("/*\n * jQuery FlexSlider v2.2.0\n * Copyright 2012 WooThemes\n */", "b")
PLAIN = script("'use strict';", "c")
SILENT = script("'use strict';", "d")


class Npm:
    """npm and the hash index, made of releases: {"name@version": {"/path": the file}}. The index names one of the
    releases that hold a file: the first given."""

    def __init__(self, releases: dict[str, dict[str, bytes]], bare: dict[str, tuple] = {}):
        self.routes: dict = {}
        by_name: dict[str, list[str]] = {}
        for release, files in releases.items():
            name, _, version = release.rpartition("@")
            by_name.setdefault(name, []).append(version)
            self.routes[f"/packages/npm/{release}?"] = {"files": [{"name": path, "hash": b64(data)} for path, data in files.items()]}
            for path, data in files.items():
                self.routes.setdefault(f"/lookup/hash/{hashlib.sha256(data).hexdigest()}",
                                       {"type": "npm", "name": name, "version": version, "file": path})
        self.routes |= {"/lookup/hash/": None, "/packages/npm/": None}
        self.routes |= {f"registry.npmjs.org/{name.replace('/', '%2F')}": {"name": name, **versions(*listed)} for name, listed in
                        sorted([*by_name.items(), *bare.items()], key=lambda each: -len(each[0]))}
        self.routes |= {"registry.npmjs.org/": None}

    def answer(self, at: str, with_what):
        """Before all else that is known."""
        self.routes = {at: with_what, **{each: answer for each, answer in self.routes.items() if each != at}}

    def scan(self, folder, files: dict[str, bytes], log=lambda line: None, **options):
        for at, data in files.items():
            (folder / "app" / at).parent.mkdir(parents=True, exist_ok=True)
            (folder / "app" / at).write_bytes(data)
        self.transport = ScriptedTransport(self.routes)
        net = Net(cache_dir=folder / "cache", transport=self.transport, sleep=lambda seconds: None, **options)
        return scan([folder / "app"], net, Options(licenses=False, vulnerabilities=False), log=log)


def found(result) -> dict[str, set[str]]:
    """What there is at each place."""
    out: dict[str, set[str]] = {}
    for item in result["components"]:
        for at in item["locations"]:
            out.setdefault(at.removeprefix("app/"), set()).add(f"{item['name']}@{item['version']} {item['confidence']}")
    return out


# ---- the path ----

@pytest.mark.parametrize("folder", ["META-INF/resources/webjars/acme-grid/2.1.0/js", "META-INF/resources/webjars/acme-grid/2.1.0-1/js",
                                    "public/node_modules/acme-grid/js"])
def test_the_release_that_the_path_names_is_asked_first(tmp_path, folder):
    """maplibre-gl 1.14.0 holds the very file of mapbox-gl 1.13.0, and so does every fork."""
    npm = Npm({"grid-fork@9.0.0": {"/js/grid.js": PLAIN}, "acme-grid@2.1.0": {"/js/grid.js": PLAIN}, "acme-grid@2.2.0": {"/js/grid.js": GRID}})
    assert found(npm.scan(tmp_path, {f"{folder}/grid.js": PLAIN})) == {f"{folder}/grid.js": {"acme-grid@2.1.0 exact"}}


def test_a_file_that_is_called_what_the_package_with_it_is_called_is_of_that_one(tmp_path):
    """Whatever folder it was copied to: the suite has it from there."""
    npm = Npm({"grid@3.0.0": {"/grid.js": PLAIN}, "acme-suite@1.0.0": {"/lib/grid.js": PLAIN}})
    at = "bower_components/acme-suite/lib/grid.js"
    assert found(npm.scan(tmp_path, {at: PLAIN})) == {at: {"grid@3.0.0 exact"}}


def test_the_folder_of_a_release_says_which_of_two_names_a_library_is_there_under(tmp_path):
    npm = Npm({"acme-ui-dist@3.1.0": {"/acme-ui.js": PLAIN}, "acme-ui@3.1.0": {"/dist/acme-ui.js": PLAIN}})
    at = "META-INF/resources/webjars/acme-ui/3.1.0/acme-ui.js"
    assert found(npm.scan(tmp_path, {at: PLAIN})) == {at: {"acme-ui@3.1.0 exact"}}


def test_every_declared_release_that_has_the_file_is_named(tmp_path):
    npm = Npm({"grid-fork@9.0.0": {"/js/grid.js": PLAIN}, "acme-grid@2.0.0": {"/js/grid.js": GRID}, "acme-grid@2.1.0": {"/js/grid.js": PLAIN},
               "acme-grid@2.10.0": {"/js/grid.js": PLAIN}, "acme-grid@2.9.0": {"/js/grid.js": PLAIN}})
    lock = "\n".join(f'acme-grid@{version}:\n  version "{version}"\n' for version in ("2.10.0", "2.0.0", "2.1.0"))
    result = npm.scan(tmp_path, {"bower_components/acme-grid/js/grid.js": PLAIN, "yarn.lock": lock.encode()})
    assert found(result)["bower_components/acme-grid/js/grid.js"] == {"acme-grid@2.1.0 exact", "acme-grid@2.10.0 exact"}


def test_scripts_of_one_folder_that_are_gone_through_side_by_side_get_the_same_word(tmp_path, monkeypatch):
    """What the lock files state there is put together by the first of them, while the others ask for it."""
    folders_above = uncovered.folders_above

    def slowly(folder):
        for above in folders_above(folder):
            time.sleep(0.01)
            yield above
    monkeypatch.setattr(uncovered, "folders_above", slowly)
    several = {f"/js/part{number}.js": script(f"/* {number} */") for number in range(8)}
    npm = Npm({f"acme-grid@{version}": several for version in ("2.0.0", "2.1.0", "2.2.0")})
    here, elsewhere = (f'acme-grid@^2.0.0:\n  version "{version}"\n'.encode() for version in ("2.1.0", "2.2.0"))
    result = npm.scan(tmp_path, {**{f"public{path}": data for path, data in several.items()},
                                 "public/yarn.lock": here, "other/yarn.lock": elsewhere})
    assert not result["scripts_without_version"]
    assert all(names == {"acme-grid@2.1.0 exact"} for at, names in found(result).items() if at.endswith(".js"))


def test_a_library_that_another_one_carries_stays_what_it_is(tmp_path):
    """dompurify in the bundle of swagger-ui: its folder's package does not have the file."""
    npm = Npm({"dompurify@3.0.1": {"/dist/purify.js": PLAIN}, "swagger-ui@5.0.0": {"/swagger-ui.js": GRID}})
    at = "META-INF/resources/webjars/swagger-ui/5.0.0/purify.js"
    assert found(npm.scan(tmp_path, {at: PLAIN})) == {at: {"dompurify@3.0.1 exact"}}


# ---- line ends ----

@pytest.mark.parametrize("published, delivered", [(PLAIN, PLAIN.replace(b"\n", b"\r\n")), (PLAIN.replace(b"\n", b"\r\n"), PLAIN)],
                         ids=["checked out with CRLF", "published with CRLF"])
def test_other_line_ends_are_no_other_file(tmp_path, published, delivered):
    npm = Npm({"acme-grid@2.1.0": {"/dist/grid.js": published}})
    # Without a word of its own only the index can tell, and that is asked with LF: Windows makes CRLF of it, seldom the reverse.
    at = "META-INF/resources/webjars/acme-grid/2.1.0/grid.js"
    result = npm.scan(tmp_path, {at: delivered})
    assert found(result) == {at: {"acme-grid@2.1.0 exact"}}
    [component] = result["components"]
    assert "line ends" in component["evidence"][0]["method"]
    assert result["script_files"] == {f"app/{at}": hashlib.sha256(delivered).hexdigest()}


CRLF = PLAIN.replace(b"\n", b"\r\n")


@pytest.mark.parametrize("at, others", [
    ("static/acme-grid.js", {}), ("static/acme-grid-2.1.0/some.js", {}), ("static/jquery.acmegrid.min.js", {}),
    ("static/dist/some.js", {"static/dist/other.js": SILENT}),
    ("static/some.js", {"package-lock.json": json.dumps(
        {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/acme-grid": {"version": "2.1.0"}}}).encode()}),
], ids=["file", "folder", "plugin", "beside", "lockfile"])
def test_a_checkout_with_crlf_is_found_where_something_speaks_for_the_package(tmp_path, at, others):
    npm = Npm({"acme-grid@2.1.0": {"/dist/some.js": PLAIN, "/dist/other.js": SILENT}, "acme-grid@2.2.0": {"/dist/some.js": GRID}})
    result = npm.scan(tmp_path, {at: CRLF, **others})
    assert "acme-grid@2.1.0 exact" in found(result)[at]
    [grid] = [item for item in result["components"] if item["name"] == "acme-grid"]
    assert any("line ends" in evidence["method"] for evidence in grid["evidence"])


@pytest.mark.parametrize("others", [{}, {"static/js/other.js": SILENT.replace(b"\n", b"\r\n")}], ids=["alone", "with another like it"])
def test_a_file_that_is_only_like_one_in_a_package_is_of_nobody_where_nothing_speaks_for_it(tmp_path, others):
    """The index names one of all the packages that have a copy of the file."""
    npm = Npm({"big-suite@4.0.0": {"/js/some.js": PLAIN, "/js/other.js": SILENT}})
    result = npm.scan(tmp_path, {"static/js/some.js": CRLF, **others})
    assert found(result) == {} and result["script_hints"]["app/static/js/some.js"] == {
        "same_as": {"package": "big-suite", "version": "4.0.0", "file": "/js/some.js"}}
    assert found(npm.scan(tmp_path, {"static/js/some.js": PLAIN}))["static/js/some.js"] == {"big-suite@4.0.0 exact"}


@pytest.mark.parametrize("package, at, header, others, is_found", [
    ("d3@7.0.0", "js/d3/some.js", "", {}, True), ("d3@7.0.0", "js/d3-old/some.js", "", {}, True), ("d3@7.0.0", "js/d3old/some.js", "", {}, False), ("d3@7.0.0", "js/d3.v7.js", "", {}, True), ("pace-progress@1.0.2", "js/pace.js", "", {}, True),
    ("json-tree-builds@1.0.0", "js/json-tree.js", "", {}, True), ("ace-builds@1.0.0", "js/ace/ext-x.js", "", {}, True), ("json-tree2@1.0.0", "js/json-tree.js", "", {}, True),
    ("jsontreejs2@1.0.0", "js/jsontree.js", "", {}, True), ("zoojs@1.0.0", "js/zoo/some.js", "", {}, True),
    ("acme-grid@2.1.1", "js/acmegrid2.1/some.js", "", {}, True),
    ("jq-builds@1.0.0", "js/jq.js", "", {}, False), ("static-assets@1.0.0", "static/some.js", "", {}, False), ("utils@1.0.0", "js/utils/some.js", "", {}, False),
    ("@acme/core@1.0.0", "js/core.js", "", {}, False), ("@acme/core@1.0.0", "js/acme/some.js", "", {}, True), ("page@1.0.0", "js/page.js", "", {}, True), ("js@1.0.0", "js/some.js", "", {}, False), ("json-tree-suite@1.0.0", "js/json-tree.js", "", {}, False),
    # What its comment says, though the number in it was not raised; and an edition of the library it says.
    ("acme-grid@2.1.1", "js/some.js", "/*! Acme Grid v2.1.0 | MIT */", {}, True),
    ("acme-grid-sass@2.1.9", "js/some.js", "/*! Acme Grid v2.1.0 | MIT */", {}, True),
    ("acme-grid-sass@2.10.0", "js/some.js", "/*! Acme Grid v2.1.0 | MIT */", {}, False),
    ("sass-acme-grid@2.1.9", "js/some.js", "/*! Acme Grid v2.1.0 | MIT */", {}, False),
    # The project whose file it is.
    ("big-suite@4.0.0", "js/some.js", "", {"package.json": b'{"name": "big-suite", "version": "4.0.0"}'}, True),
])
def test_what_speaks_for_a_package_that_has_a_file_with_other_line_ends(tmp_path, package, at, header, others, is_found):
    data = script(header or "'use strict';", "e")
    result = Npm({package: {"/lib/thing.js": data}}).scan(tmp_path, {at: data.replace(b"\n", b"\r\n"), **others})
    assert found(result).get(at) == ({f"{package} exact"} if is_found else None)


def test_who_has_the_file_as_it_is_goes_before_one_that_only_has_it_with_other_line_ends(tmp_path):
    npm = Npm({"theme@1.0.0": {"/x.js": CRLF}, "grid-suite@2.0.0": {"/x.js": PLAIN}})
    assert found(npm.scan(tmp_path, {"js/grid.js": CRLF})) == {"js/grid.js": {"theme@1.0.0 exact"}}


def test_a_tag_and_an_inner_package_need_a_sign_as_well(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/js/grid.js": PLAIN}})
    npm.routes[f"/lookup/hash/{hashlib.sha256(PLAIN).hexdigest()}"] = {"type": "gh", "name": "acme/acme-grid", "version": "v2.1.0", "file": "/js/grid.js"}
    assert found(npm.scan(tmp_path / "tag", {"js/some.js": CRLF})) == {}
    assert found(npm.scan(tmp_path / "tag with a sign", {"js/acme-grid.js": CRLF})) == {"js/acme-grid.js": {"acme-grid@2.1.0 exact"}}
    npm = Npm({"suite@1.0.0": {"/node_modules/table-kit/js/some.js": PLAIN}, "table-kit@3.0.0": {"/js/some.js": PLAIN}})
    assert found(npm.scan(tmp_path / "inner", {"js/some.js": CRLF})) == {}
    assert found(npm.scan(tmp_path / "inner with a sign", {"js/table-kit.js": CRLF})) == {"js/table-kit.js": {"table-kit@3.0.0 exact"}}


@pytest.mark.parametrize("with_line_ends", [False, True], ids=["as it is", "with crlf"])
def test_what_a_script_says_it_is_needs_no_sign_of_who_else_has_it(tmp_path, with_line_ends):
    """npm has no jQuery 1.4.4, of which many products have a copy."""
    data = script("/*!\n * Acme Grid v2.1.0\n * MIT\n */", "e")
    npm = Npm({"big-suite@4.0.0": {"/js/acme-grid.js": data}}, {"acme-grid": ("2.0.0", "2.2.0")})
    result = npm.scan(tmp_path, {"misc/acme-grid.js": data.replace(b"\n", b"\r\n") if with_line_ends else data})
    assert found(result) == {"misc/acme-grid.js": {"acme-grid@2.1.0 declared"}}


# ---- a library in somebody's vendor folder ----

VENDORED = script("/*! Acme Grid v2.1.0 | MIT */", "e")


@pytest.mark.parametrize("folder", ["vendor", "js/vendor", "assets/third-party", "Vendors", "external", "bower_components/grid"])
@pytest.mark.parametrize("releases, bare, told", [
    ({"acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}}, {}, {"acme-grid@2.1.0 declared"}),      # somebody changed it
    ({}, {"acme-grid": ("2.0.0", "2.2.0")}, {"acme-grid@2.1.0 declared"}),
    ({}, {}, set()),
], ids=["another file", "no such release", "not on npm"])
def test_a_library_in_a_package_s_vendor_folder_is_what_it_says_and_not_the_package(tmp_path, folder, releases, bare, told):
    npm = Npm({"theme@1.0.0": {f"/{folder}/acme-grid.js": VENDORED, "/theme.js": PLAIN}, **releases}, bare)
    result = npm.scan(tmp_path, {"js/acme-grid.js": VENDORED, "js/theme.js": PLAIN})
    assert found(result).get("js/acme-grid.js", set()) == told and found(result)["js/theme.js"] == {"theme@1.0.0 exact"}
    if not told:
        assert result["script_hints"] == {"app/js/acme-grid.js": {
            "same_as": {"package": "theme", "version": "1.0.0", "file": f"/{folder}/acme-grid.js"}, "says": {"name": "Acme Grid", "version": "2.1.0"}}}


@pytest.mark.parametrize("at, header, theme, is_theirs", [
    ("acme-grid.js", "Acme Grid v2.1.0", "1.0.0", True), ("acme-grid-2.1.0.min.js", "Acme Grid v2.1.0", "1.0.0", True),
    # What speaks for the theme's own: the name of the file, the version, that there is none, and a comment that says it.
    ("tables.js", "Acme Grid v2.1.0", "1.0.0", False), ("acme-grid.js", "Acme Grid v2.1.0", "2.1.0", False),
    ("acme-grid.js", "Acme Grid", "1.0.0", False), ("acme-grid.js", "Theme v1.0.0", "1.0.0", False),
])
def test_in_a_lib_folder_the_name_and_the_version_have_to_say_so(tmp_path, at, header, theme, is_theirs):
    """slickgrid has jquery.event.drop 2.2 in lib/, and msw its own Mock Service Worker."""
    data = script(f"/*! {header} | MIT */", "e")
    npm = Npm({f"theme@{theme}": {f"/lib/{at}": data}})
    result = npm.scan(tmp_path, {f"js/{at}": data})
    assert found(result) == ({} if is_theirs else {f"js/{at}": {f"theme@{theme} exact"}})
    if is_theirs:
        assert result["script_hints"][f"app/js/{at}"]["says"] == {"name": "Acme Grid", "version": "2.1.0"}


def test_a_version_that_nobody_filled_in_is_none(tmp_path):
    """The jquery.inputmask.js of AdminLTE 2.4.18 says 0.0.0, which every advisory without a first version would be for."""
    data = script("/*! Acme Grid v0.0.0 | MIT */", "e")
    npm = Npm({"theme@1.0.0": {"/js/acme-grid.js": data}}, {"acme-grid": ("0.0.0", "2.1.0")})
    assert not any("acme-grid@" in name for names in found(npm.scan(tmp_path, {"js/acme-grid.js": data})).values() for name in names)
    assert (banners.versions("0.0.0"), banners.versions("0.0"), banners.versions("0.0.10"), banners.versions("10.0")) == ([], [], ["0.0.10"], ["10.0.0"])


@pytest.mark.parametrize("change", [lambda data: data + b"parcelRequire = 1;\n", lambda data: data.replace(b"\n", b"\r\n", 5)],
                         ids=["a bundler's mark", "mixed line ends"])
def test_nor_is_it_the_package_where_the_file_shows_other_marks(tmp_path, change):
    npm = Npm({"theme@1.0.0": {"/vendor/acme-grid.js": change(VENDORED)}, "acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": change(VENDORED)})) == {"js/acme-grid.js": {"acme-grid@2.1.0 declared"}}


def test_a_bundler_s_mark_does_not_hide_which_version_a_carried_library_says(tmp_path):
    data = VENDORED + b"parcelRequire = 1;\n"
    npm = Npm({"theme@1.0.0": {"/vendor/acme-grid.js": data}}, {"acme-grid": ("2.0.0", "2.2.0")})
    result = npm.scan(tmp_path, {"js/acme-grid.js": data})
    assert found(result) == {"js/acme-grid.js": {"acme-grid@2.1.0 declared"}} and "npm has no such version" in result["components"][0]["evidence"][0]["method"]


@pytest.mark.parametrize("carrier, is_own", [("acme-grid-sass@2.1.9", True), ("acme-grid-sass@9.0.0", False), ("acme-grid-sass@2.10.0", False),
                                             ("theme-acme-grid@2.1.9", False)])
def test_an_edition_of_a_library_has_its_name_first_and_its_numbers(tmp_path, carrier, is_own):
    npm = Npm({carrier: {"/vendor/acme-grid.js": VENDORED}, "acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/some.js": VENDORED})) == {
        "js/some.js": {f"{carrier} exact" if is_own else "acme-grid@2.1.0 declared"}}


def test_a_carried_library_may_have_the_name_that_the_package_gives_it(tmp_path):
    npm = Npm({"theme@1.0.0": {"/vendor/acme-grid.js": VENDORED}, "acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/table-uncompressed.js": VENDORED})) == {"js/table-uncompressed.js": {"acme-grid@2.1.0 declared"}}


@pytest.mark.parametrize("release, header", [
    ("bootstrap-sass@3.4.3", "/* ===\n * Bootstrap: transition.js v3.4.1\n * http://getbootstrap.com\n * Copyright 2011-2019 Twitter\n * === */"),
    ("bootstrap-sass@3.4.1", "'use strict';"), ("theme@1.0.0", "'use strict';"),
])
def test_a_library_s_own_file_in_a_vendor_folder_is_its_own(tmp_path, release, header):
    data = script(header, "f")
    npm = Npm({release: {"/vendor/assets/javascripts/bootstrap/transition.js": data}, "bootstrap@3.4.1": {"/js/transition.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/transition.js": data})) == {"js/transition.js": {f"{release} exact"}}


def test_what_a_package_carries_is_of_it_in_its_own_folder(tmp_path):
    npm = Npm({"theme@1.0.0": {"/vendor/acme-grid.js": VENDORED}})
    at = "node_modules/theme/vendor/acme-grid.js"
    assert found(npm.scan(tmp_path, {at: VENDORED})) == {at: {"theme@1.0.0 exact"}}


# ---- somebody else's file ----

def test_a_file_out_of_a_package_s_examples_is_no_sign_of_the_package(tmp_path):
    npm = Npm({"big-suite@4.0.0": {"/docs/js/helper.js": PLAIN, "/index.js": GRID}})
    result = npm.scan(tmp_path, {"static/js/helper.js": PLAIN})
    assert found(result) == {} and result["unmatched_scripts"] == ["app/static/js/helper.js"]
    assert result["script_hints"] == {"app/static/js/helper.js": {
        "same_as": {"package": "big-suite", "version": "4.0.0", "file": "/docs/js/helper.js"}}}
    assert "big-suite@4.0.0 (app/static/js/helper.js)" in render_summary(result)


@pytest.mark.parametrize("files", [
    {"static/big-suite/helper.js": PLAIN},                          # its name is in the path
    {"static/js/helper.js": PLAIN, "static/js/index.js": SILENT},   # another file of it lies there
    {"static/js/helper.js": PLAIN, "package-lock.json": json.dumps(
        {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/big-suite": {"version": "4.0.0"}}}).encode()},
], ids=["path", "beside", "lockfile"])
def test_where_something_else_speaks_for_the_package_it_is_named(tmp_path, files):
    npm = Npm({"big-suite@4.0.0": {"/docs/js/helper.js": PLAIN, "/js/index.js": SILENT}})
    result = npm.scan(tmp_path, files)
    assert all("big-suite@4.0.0 exact" in found(result)[at] for at in files if at.endswith(".js"))


def test_a_file_that_a_package_took_from_another_is_of_that_one(tmp_path):
    npm = Npm({"theme@1.0.0": {"/bower_components/acme-grid/dist/grid.js": PLAIN}, "acme-grid@2.1.0": {"/dist/grid.js": PLAIN},
               "acme-grid@2.2.0": {"/dist/grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"static/some.js": PLAIN})) == {"static/some.js": {"acme-grid@2.1.0 exact"}}


def test_a_library_s_file_in_an_assets_folder_of_its_own_is_kept(tmp_path):
    """bootstrap-sass has its scripts in vendor/assets, which is where Ruby on Rails looks for them."""
    npm = Npm({"bootstrap-sass@3.4.1": {"/vendor/assets/javascripts/bootstrap/transition.js": PLAIN}})
    assert found(npm.scan(tmp_path, {"js/transition.js": PLAIN})) == {"js/transition.js": {"bootstrap-sass@3.4.1 exact"}}


def test_an_installed_package_s_own_test_folder_is_its_own(tmp_path):
    npm = Npm({"qs@6.5.2": {"/test/utils.js": PLAIN, "/lib/index.js": GRID}})
    at = "node_modules/qs/test/utils.js"
    result = npm.scan(tmp_path, {at: PLAIN, "node_modules/qs/lib/index.js": GRID})
    assert "qs@6.5.2 exact" in found(result)["node_modules/qs/lib/index.js"]
    assert found(result).get(at, {"qs@6.5.2 exact"}) == {"qs@6.5.2 exact"}


# ---- what it says of itself ----

@pytest.mark.parametrize("change", [lambda data: b"/* patched by the shop team */\n" + data, lambda data: data.replace(b"a7(", b"changed("),
                                    lambda data: b"/* patched */\r\n" + data.replace(b"\n", b"\r\n")], ids=["comment", "edited", "both"])
def test_a_library_that_somebody_changed_is_what_it_says(tmp_path, change):
    npm = Npm({"acme-grid@2.1.0": {"/dist/grid.js": GRID}})
    result = npm.scan(tmp_path, {"static/grid.js": change(GRID), "static/acme-grid.js": change(GRID)})
    # Under a name that no file of the release has it is only told what it says.
    assert found(result) == {"static/grid.js": {"acme-grid@2.1.0 declared"}}
    assert result["script_files"] == {"app/static/grid.js": hashlib.sha256(change(GRID)).hexdigest()}
    assert result["script_hints"] == {"app/static/acme-grid.js": {"says": {"name": "Acme Grid", "version": "2.1.0"}}}


def test_what_npm_does_not_confirm_is_told_and_no_component(tmp_path):
    npm = Npm({"acme-grid@2.0.0": {"/dist/grid.js": GRID}})
    result = npm.scan(tmp_path, {"static/acme-grid.js": GRID.replace(b"a7(", b"changed(")})
    assert found(result) == {} and result["script_hints"] == {
        "app/static/acme-grid.js": {"says": {"name": "Acme Grid", "version": "2.1.0"}}}
    assert "Acme Grid 2.1.0 (app/static/acme-grid.js)" in render_summary(result)


def test_scripts_that_say_the_same_of_themselves_are_all_counted():
    grid, unnamed = {"says": {"name": "Acme Grid", "version": "2.1.0"}}, {"says": {"name": "Acme Grid", "version": None}}
    assert uncovered.told_by_scripts({"script_hints": {"app/a.js": grid, "app/b.js": grid, "app/c.js": unnamed}}) == [
        "2 without a match by what the file says it is, which npm does not confirm, 1 different in all: Acme Grid 2.1.0 (app/a.js)"]
    assert uncovered.told_by_scripts({"script_hints": {"app/a.js": grid, "app/c.js": unnamed}}) == [
        "1 without a match by what the file says it is, which npm does not confirm: Acme Grid 2.1.0 (app/a.js)"]
    same = {"same_as": {"package": "acme-kit", "version": "1.0.0"}}
    assert uncovered.told_by_scripts({"script_hints": {"app/a.js": same, "app/b.js": same, "app/c.js": {"same_as": {"package": "acme-ui", "version": "3.1.0"}}}}) == [
        "3 the same as a file that a package has only among its examples, its tests or what it carries of others, from 2 versions of packages in all: "
        "acme-kit@1.0.0 (app/a.js), acme-ui@3.1.0 (app/c.js)"]


def test_what_a_script_says_of_itself_is_only_counted_at_masked_access(tmp_path):
    result = Npm({"acme-grid@2.0.0": {"/dist/grid.js": GRID}}).scan(tmp_path, {"static/acme-grid.js": GRID.replace(b"a7(", b"changed(")})
    write_all(result, tmp_path / "out")

    def told(access):
        service = Service(Config(results=tmp_path / "results", lookup="local", code_access=access),
                          net=Net(cache_dir=tmp_path / "srv", transport=ScriptedTransport({}), offline=True))
        return service.list_unidentified(service.open_result(str(tmp_path / "out"))["scan_id"])["scripts_that_tell_of_themselves"]
    assert told("masked") == {"total": 1}
    assert told("full")["first"] == [{"filename": "acme-grid.js", "says": {"name": "Acme Grid", "version": "2.1.0"}}]


def test_a_plugin_s_version_is_not_the_one_of_the_library_it_is_for(tmp_path):
    npm = Npm({"flexslider@2.2.0": {"/jquery.flexslider-min.js": SLIDER}, "jquery@2.2.0": {"/dist/jquery.js": PLAIN}})
    at = "js/jquery.flexslider-min.js"
    assert found(npm.scan(tmp_path, {at: b"/* ours */\n" + SLIDER})) == {at: {"flexslider@2.2.0 declared"}}


# ---- a library that another package has a copy of ----

LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/theme": {"version": "1.0.0"}}}).encode()


def test_a_library_is_what_it_is_beside_the_files_of_who_carries_it_as_well(tmp_path):
    """npm has no release 2.1.0 of the library, and a theme that carries its file. The whole of slickgrid 2.4.38 in a project
    has jQuery UI 1.11.3 in it."""
    npm = Npm({"theme@1.0.0": {"/lib/acme-grid.js": GRID, "/theme.js": PLAIN}}, {"acme-grid": ("2.0.0", "2.2.0")})
    alone, beside, locked = "shop/js/acme-grid.js", "blog/js/lib/acme-grid.js", "wiki/js/acme-grid.js"
    result = npm.scan(tmp_path, {alone: GRID, "shop/package.json": b'{"name": "shop"}',
                                 beside: GRID, "blog/js/theme.js": PLAIN, "blog/package.json": b'{"name": "blog"}',
                                 locked: GRID, "wiki/package.json": b'{"name": "wiki"}', "wiki/package-lock.json": LOCK})
    at = found(result)
    assert at[alone] == at[beside] == at[locked] == {"acme-grid@2.1.0 declared"} and at["blog/js/theme.js"] == {"theme@1.0.0 exact"}
    [library] = [item for item in result["components"] if item["name"] == "acme-grid"]
    method = library["evidence"][0]["method"]
    assert "npm has no such version" in method and "theme@1.0.0 has the same file (/lib/acme-grid.js)" in method


def test_the_other_copies_that_a_package_has_are_no_sign_of_it(tmp_path):
    """quizassets has some thirty libraries in it."""
    npm = Npm({"theme@1.0.0": {"/lib/acme-grid.js": GRID, "/lib/flexslider.js": SLIDER}}, {"acme-grid": ("2.0.0", "2.2.0")})
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": GRID, "js/x.js": SLIDER}))["js/acme-grid.js"] == {"acme-grid@2.1.0 declared"}


@pytest.mark.parametrize("at, data", [
    ("js/tables.js", GRID),                                                         # the file has another name
    ("js/acme-grid.js", b"/*! Other v1.0.0 */" + GRID),                             # it speaks of a second library
    ("js/acme-grid.js", GRID + b"webpackJsonp([0],{})"),                            # a bundler made it
    ("js/acme-grid.js", GRID.replace(b"v2.1.0", b"")),                              # it does not say which release
], ids=["name", "two", "bundle", "no version"])
def test_unless_all_of_a_script_speaks_for_the_library_the_package_that_has_it_is_named(tmp_path, at, data):
    npm = Npm({"theme@1.0.0": {"/js/file.js": data}}, {"acme-grid": ("2.0.0", "2.2.0")})
    assert found(npm.scan(tmp_path, {at: data})) == {at: {"theme@1.0.0 exact"}}


@pytest.mark.parametrize("package, version, named", [
    ("acme-grid-layout", "2.1.0", "acme-grid-layout@2.1.0 exact"), ("jquery-acme-grid", "2.1.3", "jquery-acme-grid@2.1.3 exact"),
    ("npm-acme-grid", "2.1.0", "acme-grid@2.1.0 declared"), ("acme-grid-bundle", "2.1.0", "acme-grid@2.1.0 declared"),
    ("acme-grid-layout", "7.0.0", "acme-grid@2.1.0 declared"), ("shop", "2.1.0", "acme-grid@2.1.0 declared"),
])
def test_a_library_that_is_published_under_a_longer_name_keeps_it(tmp_path, package, version, named):
    """masonry was taken: "Masonry PACKAGED v4.2.2" is masonry-layout 4.2.2, and npm's masonry is somebody's 0.0.2. An
    acme-grid-bundle is a copy all the same, and so is what has another number."""
    npm = Npm({f"{package}@{version}": {"/acme-grid.js": GRID}, "acme-grid@2.1.0": {"/dist/acme-grid.js": PLAIN}})
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": GRID})) == {"js/acme-grid.js": {named}}


def test_a_name_of_two_letters_is_in_too_many_others_to_be_a_shorter_one(tmp_path):
    short = script("/*! D3 v5.16.0 | BSD */")
    npm = Npm({"shopd3kit@5.16.0": {"/lib/d3.js": short}, "d3@5.16.0": {"/dist/d3.js": PLAIN}})
    assert found(npm.scan(tmp_path, {"js/d3.js": short})) == {"js/d3.js": {"d3@5.16.0 declared"}}


@pytest.mark.parametrize("package, library, named", [("acme-grid-dist@2.1.1", PLAIN, "acme-grid-dist@2.1.1 exact"),
                                                     ("@shop/acme-grid@2.1.1", GRID, "acme-grid@2.1.0 exact")])
def test_a_library_that_forgot_to_raise_the_number_in_its_banner_is_no_copy(tmp_path, package, library, named):
    """Under somebody's scope it is one, that they number on."""
    npm = Npm({package: {"/lib/acme-grid.js": GRID}, "acme-grid@2.1.0": {"/dist/acme-grid.js": library}})
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": GRID})) == {"js/acme-grid.js": {named}}


@pytest.mark.parametrize("version, named", [("2.1.0", "acme-grid@2.1.0 exact"), ("5.0.1", "acme-grid-editor@5.0.1 declared")])
def test_a_part_of_a_library_has_its_version(tmp_path, version, named):
    """"jQuery UI Accordion 1.12.1" is of jquery-ui 1.12.1, whoever has published the accordion alone."""
    part = script(f"/*! Acme Grid Editor {version} | MIT */")
    npm = Npm({"acme-grid@2.1.0": {"/ui/editor.js": part}}, {"acme-grid-editor": ("5.0.0", "5.0.2")})
    assert found(npm.scan(tmp_path, {"js/acme-grid-editor.js": part})) == {"js/acme-grid-editor.js": {named}}


@pytest.mark.parametrize("as_it_is, with_lf, at, named", [
    ("big-grid@1.0.0", "gridjs@2.0.0", "js/grid.js", "gridjs@2.0.0"), ("lightbox-kit@1.0.0", "lightbox2@2.0.0", "js/lightbox.js", "lightbox2@2.0.0"),
    ("@shop/grid@1.0.0", "grid@2.0.0", "js/grid.js", "grid@2.0.0"), ("@gridjs/grid@1.0.0", "grid@2.0.0", "js/grid.js", "@gridjs/grid@1.0.0"),
])
def test_of_two_packages_that_the_index_names_the_one_that_is_called_so_is_taken(tmp_path, as_it_is, with_lf, at, named):
    crlf = PLAIN.replace(b"\n", b"\r\n")
    npm = Npm({as_it_is: {"/x.js": crlf}, with_lf: {"/x.js": PLAIN}})
    assert found(npm.scan(tmp_path, {at: crlf})) == {at: {f"{named} exact"}}


def test_who_goes_on_with_a_library_has_the_versions_that_it_never_had(tmp_path):
    """corejs-typeahead 1.3.4 says that it is typeahead.js 1.3.3, which ended with 0.11.1."""
    npm = Npm({"free-acme-grid@2.1.4": {"/acme-grid.js": GRID}}, {"acme-grid": ("0.10.0", "0.11.1")})
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": GRID})) == {"js/acme-grid.js": {"free-acme-grid@2.1.4 exact"}}


def test_a_library_whose_name_on_npm_is_known_is_not_called_after_who_carries_it(tmp_path):
    """chosen-jquery 0.1.1 has Chosen 1.0.0, which npm has as chosen-js, from a later release on."""
    chosen = script("/*!\n * Chosen, a select box enhancer\n * Version 1.0.0\n * MIT License\n */")
    npm = Npm({"chosen-jquery@0.1.1": {"/x.js": chosen}}, {"chosen": ("0.0.1",), "chosen-js": ("1.4.2", "1.8.7")})
    assert found(npm.scan(tmp_path, {"js/jquery.chosen.js": chosen})) == {"js/jquery.chosen.js": {"chosen-js@1.0.0 declared"}}


@pytest.mark.parametrize("name, library", [("pace.js", "pace-js"), ("Glide.js", "@glidejs/glide")])
def test_a_library_called_js_is_looked_for_as_npm_writes_such_names(tmp_path, name, library):
    npm = Npm({f"{library}@3.4.1": {"/dist/x.js": PLAIN, f"/dist/{name.lower()}": PLAIN}})
    own = script(f"/*! {name} v3.4.1 | MIT License */")
    assert found(npm.scan(tmp_path, {f"js/{name.lower()}": own})) == {f"js/{name.lower()}": {f"{library}@3.4.1 declared"}}


@pytest.mark.parametrize("file, names", [("react-redux.js", None), ("shop.js", None), ("react.js", {"react@16.13.1 declared"})])
def test_a_comment_inside_a_script_is_of_a_part_unless_the_script_is_called_so(tmp_path, file, names):
    npm = Npm({"react@16.13.1": {"/index.js": PLAIN, "/umd/react.production.min.js": GRID}})
    bundle = script("(function (shop) {\n/** @license React v16.13.1\n * react-is.development.js\n */")
    assert found(npm.scan(tmp_path, {f"js/{file}": bundle})).get(f"js/{file}") == names


def test_a_package_of_the_version_that_has_no_such_file_is_another_one(tmp_path):
    """npm has a migrate 1.1.1, which is no jQuery Migrate 1.1.1."""
    migrate = script("/*! jQuery Migrate - v1.1.1 | MIT */")
    npm = Npm({"shop@1.0.0": {"/x.js": migrate}, "migrate@1.1.1": {"/index.js": PLAIN}}, {"jquery-migrate": ("1.2.1", "3.0.0")})
    assert found(npm.scan(tmp_path, {"js/jquery-migrate.js": migrate})) == {"js/jquery-migrate.js": {"jquery-migrate@1.1.1 declared"}}


def test_of_the_names_a_library_may_have_the_one_with_its_version_is_taken(tmp_path):
    """npm's fancybox has the old releases, @fancyapps/fancybox 3.5.7."""
    box = script("/*!\n * fancyBox v3.5.7\n * https://acme.example\n */")
    npm = Npm({"shop@1.0.0": {"/lib/x.js": box}, "@fancyapps/fancybox@3.5.7": {"/dist/jquery.fancybox.js": PLAIN}},
              {"fancybox": ("2.1.5", "3.0.1")})
    assert found(npm.scan(tmp_path, {"js/jquery.fancybox.js": box})) == {"js/jquery.fancybox.js": {"@fancyapps/fancybox@3.5.7 declared"}}


def test_a_copy_with_other_line_ends_in_somebody_s_package_does_not_hide_the_library(tmp_path):
    """The file as it is came from a Windows checkout inside another package; with LF it is the library's own."""
    crlf = PLAIN.replace(b"\n", b"\r\n")
    npm = Npm({"suite@0.9.0": {"/deps/opt/grid.js": crlf}, "grid-builds@1.4.14": {"/src/grid.js": PLAIN}})
    assert found(npm.scan(tmp_path, {"js/grid.js": crlf})) == {"js/grid.js": {"grid-builds@1.4.14 exact"}}


def test_a_tag_on_github_leads_to_the_release_before_a_package_of_another_name(tmp_path):
    crlf = PLAIN.replace(b"\n", b"\r\n")
    npm = Npm({"suite@0.9.0": {"/plugins/grid.js": crlf}, "acme-grid@2.1.0": {"/js/grid.js": PLAIN}, "suite@1.0.0": {"/x.js": PLAIN}})
    npm.routes[f"/lookup/hash/{hashlib.sha256(PLAIN).hexdigest()}"] = {"type": "gh", "name": "acme/acme-grid", "version": "v2.1.0", "file": "/js/grid.js"}
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": crlf})) == {"js/acme-grid.js": {"acme-grid@2.1.0 exact"}}


def test_a_release_that_is_too_big_to_be_listed_leaves_a_script_unnamed_but_looked_up(tmp_path):
    """jsDelivr answers 403 for one of more than 150 MB, today and next year."""
    npm = Npm({}, {"acme-grid": ("2.0.0", "2.1.0")})
    npm.routes = {"/packages/npm/acme-grid@2.1.0?": lambda method, url, body: (403, b'{"message": "Package size exceeded the configured limit"}'),
                  **npm.routes}
    result = npm.scan(tmp_path, {"js/acme-grid.js": GRID})
    assert not found(result) and not result["summary"]["incomplete"].get("scripts_not_looked_up")
    assert result["script_hints"] == {"app/js/acme-grid.js": {"says": {"name": "Acme Grid", "version": "2.1.0"}}}


def _published_by(npm, data, answer):
    npm.answer(f"/lookup/hash/{hashlib.sha256(data).hexdigest()}", answer)


@pytest.mark.parametrize("answer", [None, {"type": "gh", "name": "shop/pages", "version": "v1.0.0", "file": "/js/x.js"}], ids=["nothing", "a repository"])
def test_what_the_index_does_not_know_is_looked_for_in_the_release_that_the_script_says(tmp_path, answer):
    npm = Npm({"acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    _published_by(npm, GRID, answer)
    assert found(npm.scan(tmp_path, {"js/some.js": GRID})) == {"js/some.js": {"acme-grid@2.1.0 exact"}}


def test_a_tag_on_github_is_enough_to_find_the_release(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/dist/acme-grid.js": PLAIN}, "acme-grid@2.2.0": {"/dist/acme-grid.js": GRID}})
    _published_by(npm, PLAIN, {"type": "gh", "name": "acme/acme-grid", "version": "v2.1.0", "file": "/dist/acme-grid.js"})
    assert found(npm.scan(tmp_path, {"js/some.js": PLAIN})) == {"js/some.js": {"acme-grid@2.1.0 exact"}}


def test_a_version_number_in_the_code_leads_to_the_library_that_another_one_carries(tmp_path):
    colours = script("'use strict'; e.versionString=\"10.7.2\",e.highlightAuto=a,e.registerLanguage=b;")
    npm = Npm({"theme@1.0.0": {"/lib/x.js": colours}, "highlight.js@10.7.2": {"/lib/core.js": colours}})
    assert found(npm.scan(tmp_path, {"js/some.js": colours}))["js/some.js"] == {"highlight.js@10.7.2 exact"}


def test_a_file_that_a_package_has_outside_its_examples_as_well_is_its_own(tmp_path):
    npm = Npm({"big-suite@4.0.0": {"/docs/js/helper.js": PLAIN, "/js/helper.js": PLAIN}})
    assert found(npm.scan(tmp_path, {"static/js/helper.js": PLAIN})) == {"static/js/helper.js": {"big-suite@4.0.0 exact"}}


# ---- what is asked ----

def _asked(npm, what: str) -> list[str]:
    return [url for _, url, *_ in npm.transport.calls if what in url]


def test_the_folder_s_package_is_not_gone_through_for_a_file_that_nobody_published(tmp_path):
    npm = Npm({f"acme-grid@2.{minor}.0": {"/grid.js": GRID} for minor in range(3)})
    assert not found(npm.scan(tmp_path, {"bower_components/acme-grid/shop.js": SILENT}))
    assert not _asked(npm, "/packages/npm/acme-grid@")


def test_the_newest_releases_are_gone_through_and_no_more_than_so_many(tmp_path):
    several = {f"acme-grid@2.{minor}.0": {"/grid.js": PLAIN if minor == 48 else GRID} for minor in range(50)}
    npm = Npm({"grid-fork@9.0.0": {"/js/shop.js": PLAIN, "/js/other.js": SILENT}, **several, "acme-grid@3.0.0-beta.1": {"/grid.js": PLAIN}})
    at, other = "bower_components/acme-grid/shop.js", "bower_components/acme-grid/other.js"
    result = npm.scan(tmp_path / "one", {at: PLAIN})
    assert found(result) == {at: {"acme-grid@2.48.0 exact"}} and len(_asked(npm, "/packages/npm/acme-grid@")) < 5
    assert found(npm.scan(tmp_path / "two", {other: SILENT})) == {other: {"grid-fork@9.0.0 exact"}}
    assert len(_asked(npm, "/packages/npm/acme-grid@")) == staticjs.MAX_RELEASES_TRIED


def test_the_version_of_a_project_is_asked_for_only_if_npm_has_it(tmp_path):
    npm = Npm({"grid-fork@9.0.0": {"/js/grid.js": PLAIN}, "acme-grid@2.1.0": {"/grid.js": PLAIN}})
    npm.scan(tmp_path, {"js/grid.js": PLAIN, "bower_components/acme-grid/grid.js": PLAIN, "package.json": b'{"name": "acme-grid", "version": "7.7.7"}'})
    assert npm.transport.calls and not _asked(npm, "7.7.7")


def test_what_another_folder_s_lockfile_states_tells_of_releases_with_the_same_file(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/grid.js": PLAIN}, "acme-grid@2.2.0": {"/grid.js": PLAIN}})
    result = npm.scan(tmp_path, {"js/grid.js": PLAIN, "tools/yarn.lock": b'acme-grid@^2.0.0:\n  version "2.2.0"\n'})
    assert found(result)["js/grid.js"] == {"acme-grid@2.2.0 exact"}


def test_webjars_of_a_package_with_a_scope(tmp_path):
    npm = Npm({"grid-fork@9.0.0": {"/js/grid.js": PLAIN}, "@acme/grid@2.1.0": {"/grid.js": PLAIN}})
    at = "META-INF/resources/webjars/acme__grid/2.1.0/grid.js"
    assert found(npm.scan(tmp_path, {at: PLAIN})) == {at: {"@acme/grid@2.1.0 exact"}}


# ---- a part of a library ----

@pytest.mark.parametrize("banner, version", [
    ("/*\n * jQuery UI Dialog 1.7.2\n *\n * Copyright (c) 2009 AUTHORS.txt\n * http://docs.jquery.com/UI/Dialog\n */", "1.7.2"),
    ("/*!\n * jQuery UI Effects Blind 1.12.1\n * http://jqueryui.com\n */", "1.12.1"), ("/*!\n * jQuery UI :data 1.12.1\n */", "1.12.1"),
    ("/*!\n * jQuery UI Widget @VERSION\n */", None), ("/*! jQuery UI Spinner 1.20 | MIT */", None), ("/*! jQuery UI Touch Punch 0.2.2 */", None),
    ("/*! jQuery UI Dialog Extended 1.10.0 */", None),
])
@pytest.mark.parametrize("known", [False, True], ids=["to nobody", "in another package"])
def test_a_part_of_jquery_ui_is_of_jquery_ui(tmp_path, banner, version, known):
    data = script(banner, "e")
    # Names like that are on npm as well, of a holder or of somebody else.
    npm = Npm({**({"site@1.0.0": {"/misc/ui.dialog.js": data, "/misc/site.js": PLAIN}} if known else {})},
              {"jquery-ui": ("1.10.4", "1.12.1"), "jquery-ui-dialog": ("0.0.1-security",), "ui-effects-blind": ("1.12.1",), "ui-widget": ("1.0.0",)})
    result = npm.scan(tmp_path, {"js/ui.dialog.js": data, "js/site.js": PLAIN})
    at = found(result).get("js/ui.dialog.js", set())
    if version is None:
        assert not any(each.startswith(("jquery-ui", "ui-")) for each in at)
        return
    assert at == {f"jquery-ui@{version} declared"}
    [component] = [item for item in result["components"] if item["name"] == "jquery-ui"]
    assert "names a part of it" in component["evidence"][0]["method"] or known
    assert ("npm has no such version" in component["evidence"][0]["method"]) == (version == "1.7.2")


@pytest.mark.parametrize("banner, version", [
    ("/* ===\n * bootstrap-tooltip.js v2.3.1\n * http://twitter.github.com/bootstrap/javascript.html#tooltips\n * === */", "2.3.1"),
    ("/* ===\n * Bootstrap: affix.js v3.1.1\n * http://getbootstrap.com/javascript/#affix\n * === */", "3.1.1"),
    ("/*!\n  * Bootstrap alert.js v5.1.3 (https://getbootstrap.com/)\n  */", "5.1.3"),
    ("/* ===\n * bootstrap-modal.js v2.2.5\n * http://jschr.github.com/bootstrap-modal\n * === */", None),
    ("/* ===\n * bootstrap-modal.js v2.2.1\n * http://jschr.github.com/bootstrap-modal\n * === */", None),
    ("/* bootstrap-tooltip.js v0.9.1 */", None), ("/* bootstrap-tooltip.js v2.3.7 */", None), ("/* bootstrap-tooltip.js v3.9.1 */", None),
    ("/* bootstrap-tooltip-extended.js 1.0.0 */", None), ("/* Bootstrap: sidebar.js v3.1.1 */", None),
])
def test_a_part_of_bootstrap_is_of_bootstrap(tmp_path, banner, version):
    npm = Npm({}, {"bootstrap": ("3.1.1", "5.1.3"), "bootstrap-alert": ("1.0.0",), "bootstrap-tooltip": ("2.3.2", "3.1.1")})
    assert found(npm.scan(tmp_path, {"js/some.js": script(banner, "e")})) == ({"js/some.js": {f"bootstrap@{version} declared"}} if version else {})


def test_a_package_that_is_a_part_and_nothing_else_keeps_its_file(tmp_path):
    data = script("/*!\n * jQuery UI Position 1.11.4\n */", "e")
    npm = Npm({"jquery.ui.position@1.11.4": {"/jquery.ui.position.js": data}}, {"jquery-ui": ("1.10.4", "1.12.1")})
    assert found(npm.scan(tmp_path, {"js/position.js": data})) == {"js/position.js": {"jquery.ui.position@1.11.4 exact"}}


@pytest.mark.parametrize("held, told", [(("0.0.1-security",), set()), (("0.0.1-security", "0.0.1-security.0"), set()),
                                        (("2.0.0", "2.2.0"), {"acme-grid@2.1.0 declared"}), (("2.0.0-security-fix",), {"acme-grid@2.1.0 declared"}),
                                        (("0.0.1-security", "2.0.0", "2.2.0"), {"acme-grid@2.1.0 declared"})])
def test_a_name_that_npm_only_holds_is_of_no_library(tmp_path, held, told):
    npm = Npm({"theme@1.0.0": {"/vendor/acme-grid.js": GRID}}, {"acme-grid": held})
    result = npm.scan(tmp_path, {"js/acme-grid.js": GRID})
    assert found(result).get("js/acme-grid.js", set()) == told
    if not told:
        assert result["script_hints"]["app/js/acme-grid.js"]["says"] == {"name": "Acme Grid", "version": "2.1.0"}


@pytest.mark.parametrize("at, name, header, is_said", [
    ("js/grid.js", "grid-minified", "", True), ("js/grid.js", "acme.grid", "", True), ("js/grid.min.js", "@acme/grid-minified", "", True),
    # One that adds nothing to the name, or has it as a part of a word.
    ("js/grid.js", "grid.js", "", False), ("js/grid.js", "grid-dist", "", False), ("js/grid.js", "jquery.grid", "", False), ("js/grid.js", "gridlock", "", False),
    ("js/ui.js", "acme-ui", "", False),
    # The path or the comment has the whole name; npm is known to have the library under that one.
    ("js/grid-minified/grid.js", "grid-minified", "", False), ("js/grid.js", "grid-minified", "/*! Grid Minified v0.9.0 | MIT */", False), ("js/pace.js", "pace-progress", "", False),
    # npm has none of the other name.
    ("js/orbit.js", "orbit-minified", "", False), ("js/table.js", "grid-minified", "", False),
])
def test_a_script_that_is_called_like_another_package_is_told_of(tmp_path, at, name, header, is_said):
    data = script(header or "'use strict';", "e")
    npm = Npm({f"{name}@1.0.0": {"/lib/thing.js": data}}, {each: ("3.0.0",) for each in ("grid", "table", "pace", "ui")})
    result = npm.scan(tmp_path, {at: data})
    assert found(result) == {at: {f"{name}@1.0.0 exact"}}
    method = result["components"][0]["evidence"][0]["method"]
    assert ("npm also has a package called grid, and nothing at the place says" in method) == ("npm also has" in method) == is_said


def test_where_a_lock_file_asks_for_the_package_or_npm_does_not_answer_there_is_no_such_remark(tmp_path):
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/grid-minified": {"version": "1.0.0"}}}).encode()
    npm = Npm({"grid-minified@1.0.0": {"/lib/grid.js": PLAIN}}, {"grid": ("3.0.0",)})
    [grid] = [item for item in npm.scan(tmp_path / "asked", {"js/grid.js": PLAIN, "package-lock.json": lock})["components"] if "app/js/grid.js" in item["locations"]]
    assert not any("npm also has" in evidence["method"] for evidence in grid["evidence"])
    minified = npm.routes["registry.npmjs.org/grid-minified"]
    npm.answer("registry.npmjs.org/grid", _fails)
    npm.answer("registry.npmjs.org/grid-minified", minified)
    result = npm.scan(tmp_path / "failing", {"js/grid.js": PLAIN})
    assert found(result) == {"js/grid.js": {"grid-minified@1.0.0 exact"}} and "npm also has" not in str(result["components"])
    assert "script lookup failed" not in str(result["warnings"])


def test_a_part_in_a_file_of_another_name_is_not_told_of_as_another_package(tmp_path):
    npm = Npm({}, {"jquery-ui": ("1.10.4", "1.12.1"), "jquery": ("3.6.0",)})
    result = npm.scan(tmp_path, {"js/jquery.js": script("/*!\n * jQuery UI Dialog 1.12.1\n */", "e")})
    assert found(result) == {"js/jquery.js": {"jquery-ui@1.12.1 declared"}} and "npm also has" not in str(result["components"])


# ---- a library in a script that was put together ----

@pytest.mark.parametrize("top", [
    "/* the application's scripts */\nwebpackJsonp([1], {});", "/*! For license information please see vendor.js.LICENSE.txt */\nvar webpackChunk = [];",
    "webpackJsonp([1], {});",
], ids=["a comment without a version", "a pointer to the licenses", "no comment"])
@pytest.mark.parametrize("version, told", [("2.1.0", {"acme-grid@2.1.0 declared"}), ("9.9.9", set())])
def test_a_library_in_a_bundle_is_found_by_its_comment_whatever_the_bundle_is_called(tmp_path, top, version, told):
    npm = Npm({"acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    result = npm.scan(tmp_path, {"js/app.js": script(f"{top}\n/*! acme-grid v{version} | MIT */")})
    assert found(result).get("js/app.js", set()) == told
    for item in result["components"]:
        assert "the script holds more than that library" in item["evidence"][0]["method"]


def test_in_a_script_that_nobody_put_together_a_later_comment_is_of_something_in_it(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/app.js": script("/* the application's scripts */\nstart();\n/*! acme-grid v2.1.0 | MIT */")})) == {}


@pytest.mark.parametrize("top", ["start();\n/*! acme-suite v2.1.0 | MIT */", "/*! app v7.0.0 */\nstart();\n/*! acme-suite v2.1.0 | MIT */",
                                 "start();\n/*! acme-suite v2.1.0 | MIT */\nstop();\n/*! acme-grid v1.0.0 | MIT */"])
def test_nor_is_it_the_script_s_where_the_package_has_a_file_that_is_called_so(tmp_path, top):
    npm = Npm({"acme-suite@2.1.0": {"/dist/app.js": GRID}, "acme-grid@1.0.0": {"/dist/acme-grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/app.js": script(top, "e")})) == {}


@pytest.mark.parametrize("imports", ['import e from"./base.js";', "import {a as b, c} from '../base.js';\nimport * as d from './d.js'\n", 'import"./base.js";'])
def test_what_a_module_needs_is_above_its_own_comment(tmp_path, imports):
    npm = Npm({"acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    changed = script(f"{imports}\n/** @license Acme Grid v2.1.0 */", "e")
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": changed})) == {"js/acme-grid.js": {"acme-grid@2.1.0 declared"}}


# ---- without the network ----

def test_a_later_scan_without_the_network_finds_the_same(tmp_path):
    npm = Npm({"theme@1.0.0": {"/lib/acme-grid.js": GRID}, "grid-fork@9.0.0": {"/js/plain.js": PLAIN}, "plain@1.0.0": {"/js/plain.js": PLAIN}},
              {"acme-grid": ("2.0.0", "2.2.0")})
    files = {"js/acme-grid.js": GRID, "node_modules/plain/js/plain.js": PLAIN, "js/grid-fork.js": PLAIN.replace(b"\n", b"\r\n")}
    online = npm.scan(tmp_path, files)
    offline = npm.scan(tmp_path, files, offline=True)
    assert found(online) == found(offline) and len(found(online)) == 3 and not npm.transport.calls


# ---- the reader ----

@pytest.mark.parametrize("text, name, version", [
    ("/*! jQuery UI - v1.9.2 - 2012-11-23\n* http://jqueryui.com */", "jQuery UI", "1.9.2"),
    ("/*\n * Foo Widget\n * =====\n * Version: 3.2.1 (2014-01-02)\n */", "Foo Widget", "3.2.1"),
    ("// ==ClosureCompiler==\n// Foo.js v1.2.3\n// (c) Bar\n", "Foo.js", "1.2.3"),
    ("/**\n * @license AngularJS v1.6.9\n */", "AngularJS", "1.6.9"),
    ("/**\n * @name Foo Bar\n * @version 1.2.3\n */", "Foo Bar", "1.2.3"),
    ("/*\r\n * Foo v1.2.3\r\n */", "Foo", "1.2.3"),
    ("/*!\n * Foo Tree 1.0 Alpha-1\n */", "Foo Tree", "1.0 Alpha-1"),
    ("// Name: Foo Editor\n// Version: 1.3\n", "Foo Editor", "1.3"),
    ("/*! https://mths.be/punycode v1.4.1 by @mathias */", "punycode", "1.4.1"), ("// https://d3js.org v5.16.0", "d3js.org", "5.16.0"),
    ("/* Foo: 3.2.1 */", "Foo", "3.2.1"), ("/* Foo: version 3.2 */", "Foo", "3.2"),
    ("/*\n * Foo Grid\n *\n * Version 1.1.\n */", "Foo Grid", "1.1"),
    ("/*\n * Project: Foo Notify = v3.1.3\n */", "Foo Notify", "3.1.3"), ("/* FixedFoo 3.2.2 */", "FixedFoo", "3.2.2"),
    ("/*!\n * foo - Foo is an awesome editor with everything in it for you\n * Version: v4.22.5\n */", "foo", "4.22.5"),
    ("/*\n  @package FOO - a library\n  @version version: 3.2.0-beta\n*/", "FOO", "3.2.0-beta"),
    ("/**\n * foo - http://foojs.com - A bit like Bar, but much smaller and not as bright - 2.3.9\n */", "foo", "2.3.9"),
    ("/**\n @Name：foo v3.0.1\n */", "foo", "3.0.1"), ("/*\n * Foo Strings\n * Version '3.3.6'\n */", "Foo Strings", "3.3.6"),
    ("/** @license\n * JS Foo <http://foo.example/js-foo/>\n * Version: 1.0.0 - Build: 268\n */", "JS Foo", "1.0.0"),
    ("// FooLayers. See https://foo.example/\n// Version: v4.6.5\n", "FooLayers", "4.6.5"),
    ("/*\n *  / _// _/ __\n *  \\/  /____/     version 2.48.2\n *\n * Contains:\n * Cross-Browser Split 1.1.1\n */", "", "2.48.2"),
    ("/**\n * A grid for every page\n * @name Foo Grid\n * @version 1.2.3\n */", "Foo Grid", "1.2.3"), ("/* Foo v1.2.3-beta. All of it */", "Foo", "1.2.3-beta"),
    ("// Foo v1.2.3\r// MIT\rvar bar = 'Bar 2.0.0';", "Foo", "1.2.3"),
    ("/*! Foo v@1.8.0 foo.example | foo.example/license */", "Foo", "1.8.0"),
    ("/*\r * Foo Grid\r * A grid for each page\r * @version 1.2.3\r */", "Foo Grid", "1.2.3"),
])
def test_a_name_and_a_version_are_read_from_the_opening_comment(text, name, version):
    assert banners.said(text.encode())[0][:2] == (name, version)


@pytest.mark.parametrize("text", [
    "/* requires jQuery v1.7.0 */", "/* Licensed under the Apache License, Version 2.0 */", "/* compatible with IE 9.0.1 */",
    "/* built with Rollup v2.3.4 */", "var x = 1; /*! Foo v1.2.3 */", "/* see https://example.org/foo/1.2.3/ */", "/* @author A B */",
    "/* Foo is free software under the terms of the GNU Lesser General Public\n * License, either version 2.1 of the License, or later */",
    "/**\n * @license https://opensource.org/licenses/OSL-3.0 Open Software License (OSL 3.0)\n */",
    "/* Shop scripts\n * Open Software License version 3.0\n */", "/* zoom: {\n     amount: 1.5\n } */",
    "/*\n * Foo MD5\n *\n * Based on\n * A Message Digest Algorithm, as defined there.\n * Version 2.2 Copyright (C) Paul\n */",
    "/*\n * Foo\n *\n * Contains:\n *\n * Bar Split 1.1.1\n */",
    "/* the color of the\n * crosshair (default is \"rgba(170, 0, 0, 0.80)\") */",
    "/* distributed on an AS IS basis, without warranties or conditions of any\n * KIND, either express or implied.\n * version 4.2.1 */",
    "/* Here the menu of our own shop begins 1.2.3 */",
])
def test_what_a_comment_says_of_others_is_no_name(text):
    assert not [said for said in banners.said(text.encode()) if said.name]


@pytest.mark.parametrize("comment, at, expected", [
    ("Pace 1.0.2", "pace.js", "pace-progress"), ("Cropper.js v2.3.1", "cropper.js", "cropperjs"), ("printThis v2.0.0", "x.js", "print-this"),
    ("DataTables Buttons 4.1.4", "dataTables.buttons.js", "datatables.net-buttons"), ("Foo Plugin for jQuery 3.1.0", "x.js", "foo"),
    ("foo_editor v5.6.1", "x.js", "foo-editor"), ("AngularJS v1.8.3", "angular-sanitize.js", "angular-sanitize"),
    ("foo (FORK) - updated 2024-08-13 (v2.32.0)", "x.js", "foo"), ("Foo PACKAGED v4.2.2", "foo.pkgd.js", "foo"),
    ("asFoo v0.4.4\n * https://github.com/acme/jquery-asFoo", "x.js", "jquery-asFoo"),
    ("Version: 0.9.0\n * https://github.com/acme/js-foo1.git", "x.js", "js-foo1"),
    ("jQuery Foo 3.1.0", "x.js", "foo"), ("Core JS 3.2.1", "x.js", "core-js"),
    ("== malihu jquery custom scrollbar plugin ==\n * Version: 3.1.5", "jquery.mCustomScrollbar.js", "malihu-custom-scrollbar-plugin"),
])
def test_the_names_that_npm_may_have_it_under(comment, at, expected):
    [said] = banners.said(f"/*!\n * {comment}\n */".encode())
    assert expected in banners.names(said, at)


def test_of_the_names_that_one_library_has_on_npm_its_own_is_asked_for_first():
    assert banners.names(banners.Said("jQuery UI", "1.12.1"), "jquery-ui.js")[:2] == ["jquery-ui", "jquery-ui-dist"]
    assert banners.names(banners.Said("Chosen", "1.8.7"), "chosen.jquery.js")[0] == "chosen-js"
    # Where only a version is told, npm is not asked whether it has something of the file's name.
    assert banners.names(banners.Said("", "0.9.0", repositories=("js-foo1",)), "stats.js") == ["js-foo1"]


@pytest.mark.parametrize("written, versions", [("3.51.0-2014.06.20", ["3.51.0"]), ("2.9.7+5g5ho", ["2.9.7"]), ("1.9", ["1.9.0"]),
                                               ("1.9-beta", []), ("2.0.0-rc.1", ["2.0.0-rc.1"])])
def test_a_version_is_asked_for_as_npm_would_write_it(written, versions):
    assert banners.versions(written) == versions


@pytest.mark.parametrize("said, own, alike", [("Datepicker for Bootstrap", "bootstrap-datepicker", True), ("Foo", "foogrid.extended", True),
                                              ("Foo Grid", "foo", True), ("D3", "d3-tip", False), ("Bar", "foogrid", False)])
def test_whether_the_words_are_of_what_the_script_is_called(said, own, alike):
    assert banners.is_alike(said, own) is alike


def test_a_repository_that_a_script_was_made_from_is_not_its_own():
    [said] = banners.said(b"/*\n * Foo v1.5.2\n * https://github.com/acme/foo-tool\n * Resources (based on):\n * https://github.com/a/bar\n */")
    assert said.repositories == ("foo-tool",)
    [said] = banners.said(b"/*\n * Foo v1.5.2\n * Based on https://github.com/a/bar\n */")
    assert not said.repositories


def test_the_version_of_what_is_in_a_script_is_not_the_script_s(tmp_path):
    """jquery.terminal has "Cross-Browser Split 1.1.1" in it, and npm a jquery.terminal 1.1.1."""
    npm = Npm({"acmetree@1.4.1": {"/acmetree.js": script("/* another */")}})
    assert not found(npm.scan(tmp_path, {"js/acmetree.js": script("/*\n * Browser Split 1.4.1\n * MIT License\n */", "b")}))


def test_a_line_of_text_above_a_version_is_no_name_in_a_project_s_own_script(tmp_path):
    """"Functions for ajaxified updates", "@version 4.2.0": the updates.js of WordPress."""
    npm = Npm({"acmetree@4.2.1": {"/acmetree.js": script("/* another */")}})
    own = script("/**\n * Functions for an acmetree\n *\n * @version 4.2.1\n */", "b")
    assert not found(npm.scan(tmp_path, {"js/acmetree.js": own}))


@pytest.mark.parametrize("at, version, names", [
    ("js/moment-timezone.min.js", "0.5.31", ["moment-timezone", "moment-timezone.js", "moment-timezonejs"]),
    ("js/jquery.mousewheel-3.0.4.pack.js", "3.0.4", ["jquery.mousewheel", "jquery-mousewheel", "jquery.mousewheel.js", "jquery.mousewheeljs"]),
    ("js/slick.min.js", "1.8.1", ["slick-carousel", "slick", "slick.js", "slickjs"]),
    ("js/jquery.validate.unobtrusive.js", "4.0.0", ["jquery-validation-unobtrusive"]), ("js/anime.js", "2.0.0", []),
    ("js/stats.js", "1.0.0", []), ("js/stats.js", "1.0", []), ("js/grid.js", "0.1.1", []), ("js/grid.js", "3.0.0", []),
])
def test_the_file_s_own_name_is_enough_only_with_a_version_that_says_something(at, version, names):
    """Every project has a stats.js, and npm something of that name in 1.0.0."""
    assert banners.names_by_the_file(at, version) == names


@pytest.mark.parametrize("line, named", [
    (" * Licensed under the Foo license", True), (" * https://acmetree.example/docs", True), (" * svn://acmetree.example/a", True),
    (" * Copyright 2014 Acme", True), (" * @author Acme | MIT", True), (" * @output js/acmetree.js", False),
])
def test_a_project_s_own_script_is_not_a_package_that_has_its_name_and_version(tmp_path, line, named):
    """WordPress has an updates.js with "@version 4.2.0", and npm an updates@4.2.0."""
    npm = Npm({"acmetree@4.2.1": {"/acmetree.js": script("/* another */")}})
    top = f"/**\n * Shows what is in a folder, and what is below it when asked.\n *\n * @version 4.2.1\n{line}\n */"
    assert found(npm.scan(tmp_path, {"js/acmetree.js": script(top, "b")})) == (
        {"js/acmetree.js": {"acmetree@4.2.1 declared"}} if named else {})


@pytest.mark.parametrize("at", ["js/acmetree.js", "js/jquery.acmetree.min.js"])
def test_a_library_that_npm_has_in_no_such_release_is_not_named_after_who_carries_it(tmp_path, at):
    """jsTree 1.0-rc3 is in no release of jstree on npm, and cuke-tree carries a copy."""
    tree = script("/*\n * acmeTree 1.0-rc3\n * http://acmetree.com/\n */", "e")
    npm = Npm({"cuke-tree@0.1.0": {"/js/acmetree.js": tree}}, {"acmetree": ("3.0.0", "3.1.0")})
    result = npm.scan(tmp_path, {at: tree.replace(b"\n", b"\r\n")})
    assert not found(result) and ": acmeTree 1.0-rc3 (" in render_summary(result)


def test_a_long_comment_without_a_name_is_read_in_no_time():
    import time
    began = time.perf_counter()
    for text in ("/*" + " *" * 2000, "/* " + "a-" * 2000, "/* " + "1." * 2000, "//" + "\n//" * 1300, "/* " + "(v " * 1300,
                 *(f"/* {'1a' * 1000}{more * 1000}" for more in ("=", ": ", "- ", "-", "1a"))):
        banners.said(text.encode())
    assert time.perf_counter() - began < 1


# ---- lookups that are not answered ----

def _fails(*args):
    raise ConnectionError("gone")


def test_a_lookup_that_fails_for_one_copy_leaves_what_was_found_of_the_others(tmp_path):
    """The path of one says which release it is of; for the other the registry has to be asked, and does not answer."""
    in_a_jar, copied = "META-INF/resources/webjars/acme-grid/2.1.0/grid.js", "js/some.js"
    npm = Npm({"acme-grid@2.1.0": {"/grid.js": PLAIN}})
    npm.answer("registry.npmjs.org/acme-grid", _fails)
    result = npm.scan(tmp_path, {in_a_jar: PLAIN, copied: PLAIN}, retries=1)
    assert found(result) == {in_a_jar: {"acme-grid@2.1.0 exact"}}
    assert result["summary"]["incomplete"].get("scripts_not_looked_up", 0) == 1 and result["unmatched_scripts"] == [f"app/{copied}"]
    assert result["scripts_not_looked_up"] == [f"app/{copied}"]
    assert any("script lookup failed" in warning for warning in result["warnings"])


def test_the_scripts_that_were_not_looked_up_are_in_the_order_of_where_they_are(tmp_path):
    npm = Npm({})
    npm.routes = {"/lookup/hash/": _fails}
    said = []
    result = npm.scan(tmp_path, {"js/a.js": PLAIN, "js/b.js": GRID, "js/c.js": PLAIN}, log=said.append, retries=1)
    [line] = [line for line in said if line.startswith("scripts matched to npm releases: ")]
    assert line.startswith("scripts matched to npm releases: 0 of 0 looked up; 2 could not be looked up; ")
    assert result["scripts_not_looked_up"] == ["app/js/a.js", "app/js/b.js", "app/js/c.js"] and result["summary"]["incomplete"]["scripts_not_looked_up"] == 2


def test_a_release_that_could_not_be_looked_into_leaves_a_script_not_looked_up(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/dist/acme-grid.js": GRID}})
    _published_by(npm, GRID, None)
    npm.answer("/packages/npm/acme-grid@2.1.0?", _fails)
    result = npm.scan(tmp_path, {"js/acme-grid.js": GRID}, retries=1)
    assert not found(result) and result["summary"]["incomplete"]["scripts_not_looked_up"] == 1


def test_a_check_that_failed_beside_an_answer_is_told(tmp_path):
    """The theme has the file; whether npm has the library that it says it is could not be asked."""
    npm = Npm({"theme@1.0.0": {"/js/acme-grid.js": GRID}})
    npm.answer("registry.npmjs.org/acme-grid", _fails)
    result = npm.scan(tmp_path, {"js/acme-grid.js": GRID}, retries=1)
    assert found(result) == {"js/acme-grid.js": {"theme@1.0.0 exact"}}
    [warning] = [each for each in result["warnings"] if "js/acme-grid.js" in each]
    assert "gone" in warning


def test_without_the_network_a_check_that_the_cache_does_not_have_is_no_failure(tmp_path):
    npm = Npm({"theme@1.0.0": {"/js/acme-grid.js": GRID}})
    npm.scan(tmp_path, {"js/acme-grid.js": GRID})
    asked = {url for method, url, _ in npm.transport.calls if method == "GET" and "registry.npmjs.org/acme-grid" in url}
    online = Net(cache_dir=tmp_path / "cache", transport=npm.transport)
    assert asked
    for url in asked:
        online._path("GET", url, None, None).unlink()
    result = npm.scan(tmp_path, {"js/acme-grid.js": GRID}, offline=True)
    assert found(result) == {"js/acme-grid.js": {"theme@1.0.0 exact"}} and not any("lookup failed" in text for text in result["warnings"])


def test_without_the_network_a_script_that_was_never_looked_up_is_counted_and_is_no_failure(tmp_path):
    result = Npm({}).scan(tmp_path, {"js/some.js": PLAIN, "META-INF/resources/webjars/acme-grid/2.1.0/some.js": PLAIN}, offline=True)
    assert result["summary"]["incomplete"]["scripts_not_looked_up"] == 1
    assert result["scripts_not_looked_up"] == ["app/META-INF/resources/webjars/acme-grid/2.1.0/some.js", "app/js/some.js"]
    assert not any("lookup failed" in text for text in result["warnings"])


def test_a_library_that_is_known_by_its_comment_is_not_also_said_to_be_packed_into_itself(tmp_path):
    purify = b"/*! DOMPurify 2.3.3 */\n" + bundle(PURIFY % "2.3.3")
    npm = Npm({"dompurify@2.3.3": {"/dist/purify.js": purify + b"//"}})
    [item] = npm.scan(tmp_path, {"js/purify.js": purify})["components"]
    assert (item["name"], [one["confidence"] for one in item["evidence"]]) == ("dompurify", ["declared"])


@pytest.mark.parametrize("offline", [False, True])
def test_a_scan_goes_on_where_nobody_says_whether_a_file_is_the_project_s_own(tmp_path, offline):
    """The project is called what the package is that has the file."""
    at = "META-INF/resources/webjars/acme-grid/2.1.0/grid.js"
    npm = Npm({"acme-grid@2.1.0": {"/grid.js": PLAIN}})
    if offline:
        assert found(npm.scan(tmp_path, {at: PLAIN})) == {at: {"acme-grid@2.1.0 exact"}}
    npm.answer("registry.npmjs.org/acme-grid", _fails)
    result = npm.scan(tmp_path, {"package.json": b'{"name": "acme-grid", "version": "9.9.9-shop"}', at: PLAIN}, retries=1, offline=offline)
    assert found(result) == {} and result["summary"]["incomplete"].get("scripts_not_looked_up", 0) == 1
    assert result["unmatched_scripts"] == [f"app/{at}"]


def test_a_file_among_a_package_s_examples_is_not_taken_for_the_package_where_its_files_are_not_known(tmp_path):
    npm = Npm({"big-suite@4.0.0": {"/docs/js/helper.js": PLAIN, "/index.js": GRID}})
    npm.answer("/packages/npm/big-suite@", _fails)
    result = npm.scan(tmp_path, {"js/helper.js": PLAIN}, retries=1)
    assert found(result) == {} and result["summary"]["incomplete"].get("scripts_not_looked_up", 0) == 1


def test_a_release_that_npm_no_longer_lists_is_no_version_of_the_file(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/grid.js": PLAIN}})
    npm.answer("registry.npmjs.org/acme-grid", versions("2.0.0", "2.2.0"))
    [open_] = npm.scan(tmp_path, {"js/some.js": PLAIN})["scripts_without_version"]
    assert open_["same_file_in"] == ["2.1.0"] and "does not list" in open_["reason"]


def test_a_project_s_own_example_is_the_project_s(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/examples/some.js": PLAIN, "/grid.js": GRID}})
    of = lambda name: npm.scan(tmp_path / name, {"package.json": json.dumps({"name": name, "version": "9.9.9"}).encode(), "js/some.js": PLAIN})  # noqa: E731
    assert of("acme-grid")["project_scripts"] == ["app/js/some.js"]
    assert of("shop")["unmatched_scripts"] == ["app/js/some.js"]


TOO_LARGE = (403, json.dumps({"status": 403, "message": "Package size exceeded the configured limit of 150 MB."}).encode())


@pytest.mark.parametrize("own, version", [(PLAIN, None), (GRID, "2.1.0")])
def test_a_release_whose_files_are_not_listed_leaves_open_which_one_a_script_is_of(tmp_path, own, version):
    """jsDelivr lists no release of more than 150 MB, as those of jointjs 3.3 and 3.4 are. The script may say it itself."""
    npm = Npm({"acme-grid@2.1.0": {"/grid.js": own}, "acme-grid@2.2.0": {"/grid.js": own}})
    npm.answer("/packages/npm/acme-grid@2.2.0?", TOO_LARGE)
    result = npm.scan(tmp_path, {"js/some.js": own}, retries=1)
    assert found(result) == ({"js/some.js": {f"acme-grid@{version} exact"}} if version else {})
    assert not result["summary"]["incomplete"].get("scripts_not_looked_up", 0)
    if not version:
        [open_] = result["scripts_without_version"]
        assert (open_["package"], open_["same_file_in"]) == ("acme-grid", ["2.1.0"]) and "too large" in open_["reason"]


def test_any_other_refusal_is_a_lookup_that_was_not_made(tmp_path):
    npm = Npm({"acme-grid@2.1.0": {"/grid.js": PLAIN}, "acme-grid@2.2.0": {"/grid.js": PLAIN}})
    npm.answer("/packages/npm/acme-grid@2.2.0?", (403, b"blocked by the proxy"))
    result = npm.scan(tmp_path, {"js/some.js": PLAIN}, retries=1)
    assert found(result) == {} and result["summary"]["incomplete"].get("scripts_not_looked_up", 0) == 1


# ---- comments ----

def test_a_comment_that_tells_of_several_libraries_names_none_of_them_for_the_file(tmp_path):
    """The index has the file as that of the package that joined them."""
    both = script("/*! Acme Grid v2.1.0\n * Foo Table v4.1.0 */")
    npm = Npm({"grid-and-table@1.0.0": {"/acme-grid.js": both}, "acme-grid@2.1.0": {"/acme-grid.js": GRID}})
    assert found(npm.scan(tmp_path, {"js/acme-grid.js": both})) == {"js/acme-grid.js": {"grid-and-table@1.0.0 exact"}}


@pytest.mark.parametrize("further, has_others", [
    ("Foo Table v4.1.0", True), ("Acme Grid v2.0.0: first release", False), ("Requires jQuery v1.9.1 or later", False),
    ("@version 2.1.0", False), ("speed: 1.5", False), ("Released under the MIT license", False)])
def test_what_else_a_comment_has_a_version_of(further, has_others):
    [said] = banners.said(f"/*!\n * Acme Grid v2.1.0\n * {further}\n */".encode())
    assert (said.name, said.version, said.has_others) == ("Acme Grid", "2.1.0", has_others)
    lines = banners.said(f"// Acme Grid v2.1.0\n// {further}\n".encode())
    assert [each.has_others for each in lines] == [has_others]


def test_what_is_at_the_top_of_a_script_made_of_several_is_in_it(tmp_path):
    """all.js begins with jQuery, react-redux.js with react-is, whose comment says React."""
    npm = Npm({"jquery@3.6.0": {"/dist/jquery.js": PLAIN}, "react@16.13.1": {"/umd/react.production.min.js": PLAIN}})
    query, react = (script(banner) for banner in ("/*! jQuery v3.6.0 | MIT */", "/** @license React v16.13.1\n * react-is.production.min.js\n */"))
    joined = query + b"/*! Foo v4.1.0 */\n" + SILENT
    result = npm.scan(tmp_path, {"js/all.js": joined, "js/shop.js": query, "js/react-redux.js": react})
    assert found(result) == {"js/all.js": {"jquery@3.6.0 declared"}}
    assert {at: hint["says"]["name"] for at, hint in result["script_hints"].items()} == {"app/js/shop.js": "jQuery", "app/js/react-redux.js": "React"}


def test_a_sentence_over_a_project_s_own_script_is_not_the_name_of_a_package(tmp_path):
    """npm has something of every short name."""
    npm = Npm({"updates@4.2.0": {"/updates.js": PLAIN}})
    own = script("/**\n * Updates for the settings page\n * @version 4.2\n */")
    assert found(npm.scan(tmp_path, {"js/updates.js": own})) == {}
    # With a licence over it, it is given to others.
    given = script("/**\n * Updates for the settings page\n * @version 4.2\n * @license MIT\n */")
    assert found(npm.scan(tmp_path / "given", {"js/updates.js": given})) == {"js/updates.js": {"updates@4.2.0 declared"}}


@pytest.mark.parametrize("line", [
    "Foo" + " " * 8 + "version" + " " * 900 + "1.2.3" + "a" * 900 + "/bar", "Foo version " + "1.2" * 1300 + "/x", "Foo " + "(" * 900 + "1.2" * 900 + "/x",
    "Foo" + "-" * 4000, "* " * 2000, "https://" + "a/" * 2000, "a " * 2000 + "1.2.3a/x"])
def test_no_comment_takes_long_to_read(line):
    began = time.perf_counter()
    for said in banners.said(f"/*! {line} */".encode()):
        banners.names(said, "js/foo.js")
    assert time.perf_counter() - began < 2


@pytest.mark.parametrize("file", ["jquery-patched.js", "jquery.custom.min.js", "jquery-3.6.0.modified.js"])
def test_a_copy_that_is_called_changed_is_still_the_library_s(tmp_path, file):
    own = script("/*! jQuery v3.6.0 | (c) OpenJS Foundation */", "p")
    npm = Npm({"jquery@3.6.0": {"/dist/jquery.js": PLAIN}})
    assert found(npm.scan(tmp_path, {f"js/{file}": own})) == {f"js/{file}": {"jquery@3.6.0 declared"}}
