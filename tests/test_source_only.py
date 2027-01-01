"""Source code that came without what is built from it: what it imports is not in the result, and every output says so."""
import csv
import json
import struct
import time
import tracemalloc

import pytest

from binwitness import classfile, cli, coverage, source_only
from binwitness.comparison import compare_results
from binwitness.source_only import Sources
from helpers import make_class, make_image, make_jar, make_zip
from test_pypi import offline

SERVICE = """/* Copyright */
package com.acme.shop;

import java.util.List;
import com.alibaba.fastjson.JSON;
import static org.apache.commons.lang3.StringUtils.isBlank;
import org.springframework.web.bind.annotation.*;
import com.acme.shop.model.Order;
import com.acme.shop.model.Order.Line;

public class Service { }
"""
ORDER = "package com.acme.shop.model;\npublic class Order { public static class Line { } }\n"
SOURCE = {"src/com/acme/shop/Service.java": SERVICE, "src/com/acme/shop/model/Order.java": ORDER}
IMPORTED = ["com.alibaba.fastjson", "org.apache.commons.lang3", "org.springframework.web.bind.annotation"]
PAGE = """<template><div>import no from 'no'</div></template>
<script>
import Vue from 'vue'
import request from '@/utils/request'
</script>
"""
CLEAN = make_jar("org.clean", "clean", "1.0", {"org/clean/Tool.class": make_class("org/clean/Tool")})


def scanned(tmp_path, files, *args, name="app", expected=0):
    """``name``: of the folder scanned, and with "-out" of that with the result."""
    for path, content in files.items():
        (tmp_path / name / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name / path).write_bytes(content if isinstance(content, bytes) else content.encode())
    out = tmp_path / f"{name}-out"
    assert cli.main(offline(tmp_path, tmp_path / name, "-o", str(out), *args)) == expected
    return json.loads((out / "binwitness.json").read_text("utf-8"))


def imported(result, ecosystem="Java"):
    return list((result["source_only"].get(ecosystem) or {"imports": ()})["imports"])


# ---- what is read of a file ----

def java(text):
    return source_only._read_java(text)


def test_the_imports_of_a_java_file_are_read_up_to_its_first_declaration():
    assert java(SERVICE) == ("com.acme.shop", {
        "com.alibaba.fastjson": 5, "org.apache.commons.lang3": 6, "org.springframework.web.bind.annotation": 7, "com.acme.shop.model": 8})
    assert java('package a;\n// import b.C;\n/* import b.D;\n */ import x . y . Z ;class E { String s = """\nimport b.F;\n"""; }') == ("a", {"x.y": 4})
    assert java("import b.C;\r\nimport b.D;\r\nimport c.E;") == (None, {"b": 1, "c": 3})
    assert java("package/**/a;import/*\n*/b.C;import static//\nc.D.e;") == ("a", {"b": 1, "c": 2})
    sources = Sources()
    sources.take("app/src/a/A.java", b"package a;//\rimport b.C; //\r\nimport c.D;")
    assert sources.java[0].imports == {"b": 2, "c": 3}
    # A class in no package cannot be imported, and a file with nothing but an annotation first is a package-info.java.
    assert java("package a;\nimport Main;") == ("a", {}) and java("@NonNull package a; import b.C;") == (None, {})


@pytest.mark.parametrize("name, is_told", [
    ("java.util.List", False), ("javax.sql.DataSource", False), ("javax.annotation.Resource", False), ("javax.xml.bind.JAXB", False), ("org.w3c.dom.Node", False),
    ("com.sun.net.httpserver.HttpServer", False), ("android.app.Activity", False), ("sun.misc.Unsafe", False),
    ("javax.mail.Session", True), ("javax.annotation.concurrent.Immutable", True), ("javax.servlet.Servlet", True), ("com.sun.jna.Library", True),
    ("android.support.v7.app.A", True), ("javassist.CtClass", True), ("androidx.core.A", True), ("sunny.A", True)])
def test_what_a_java_runtime_brings_is_not_asked_for(name, is_told):
    assert bool(java(f"import {name};")[1]) is is_told


def script(text, name="a.ts"):
    sources = Sources()
    sources.take(f"app/web/{name}", text.encode())
    told = sources.found((), (), list).get("npm")
    return {name: one["first"].rpartition(":")[2] for name, one in told["imports"].items()} if told else {}


def test_what_a_script_imports_by_name_is_a_package():
    assert script("""import Vue from 'vue'
import { a,
  b } from "@scope/pkg/lib/x";
import 'normalize.css/normalize.css'
import * as echarts from "echarts"; import type { T } from 'types-only'
export { get } from 'lodash/get'
import x from './x'; import/**/React from 'react'
/* of */ import 'late'
""") == {"vue": "1", "@scope/pkg": "3", "normalize.css": "4", "echarts": "5", "types-only": "5", "lodash": "6", "react": "7", "late": "8"}


@pytest.mark.parametrize("text", [
    "import x from './x'", "import x from '../x'", "import x from '/x'", "import x from '@/x'", "import x from '~/x'", "import x from '#/x'",
    "import fs from 'fs'", "import fs from 'node:fs'", "import p from 'fs/promises'", "import x from 'https://a.example/x.js'", "import x from 'virtual:x'",
    "// import x from 'x'", "/* \nimport x from 'x'\n*/", "const x = `import x from ${'x'}`", "const f = () => import('x')", "import x from 'X Y'",
    "const shown = `\nimport x from 'x'\n`", "const shown = `${`a`}\nimport x from 'x'\n`; import('y')",
    "const s = \";import 'x'\";", "let n = 1; // ;import 'x'", "const s = '\\';import \"x\"'", "<?xml version='1.0'?>\n<TS><source>a; import 'x'</source></TS>",
    "import x from 'web/x'", "import x from '@web/x'"])
def test_what_is_no_package_is_not_told(text):
    """The last two: a folder of the source's own, under a name that only its build knows."""
    assert script(text) == {}


@pytest.mark.parametrize("before", ["const s = \"`\"", "let x = 0; // `", "const s = `\\\\`", "const s = '\\'`'", "const s = /\\`/", "// don't", "<p>don't</p>", "const s = 'a /* b'",
                                    "const s = 'https://a.example'", "const s = `//`", "/* ` */", "<number>1;", "let a = `a;\nb`;",
                                    "<TS>1;", "const s = '\0';", "const s = 'a; b'"])
def test_what_is_before_an_import_does_not_hide_it(before):
    assert script(f"{before}\nimport 'vue'") == {"vue": str(2 + before.count("\n"))}


def test_of_a_vue_file_only_the_script_is_read():
    assert script(PAGE, "a.vue") == {"vue": "3"}
    assert script("<!-- <script>\nimport x from 'x'\n</script> -->\n<script setup lang='ts'>\nimport y from 'y'", "a.vue") == {"y": "5"}


def test_a_file_made_to_take_long_does_not():
    began = time.monotonic()
    for text in ("/*" * 32000, "<!--" * 16000, "<script " * 8000, "<script>" * 8000, "import a" * 8000, "import {" * 8000, "import a\n" * 7000, " " * 64000,
                 "import a." + "a." * 32000, "//\n" * 20000, "/**/" * 16000, "export *" * 8000, "import\n" * 9000, "export {\n" * 7000,
                 "'" + "\\'" * 32000, "`" + "\\`" * 32000, "'" + "\\'" * 32000 + "\\", "`" * 64001, "\\" * 64001, "import'a';" * 6000, "/`" * 32000, "'\n" * 32000,
                 "import a\n\n" * 6000, "import" + "\n" * 64000, "import a" + "\n " * 32000, "import a from\n" * 4500):
        java(text), java(f"package a;{text}"), script(text), script(text, "a.vue"), script(f"<script>{text}", "a.vue")
    assert time.monotonic() - began < 10


def test_an_import_without_an_end_does_not_take_the_next():
    assert script("import a\nimport b from 'b'\nexport {\n  c\nexport * from 'd'\nimport {\n  importer,\n  exported\n} from 'e'") == {"b": "2", "d": "5", "e": "9"}


# ---- when it is told ----

def test_source_alone_is_told_with_what_it_imports(tmp_path):
    result = scanned(tmp_path, SOURCE)
    assert result["source_only"] == {"Java": {"folders": {"app/src": 2}, "imports": {
        name: {"files": 1, "first": f"app/src/com/acme/shop/Service.java:{line}"} for name, line in zip(IMPORTED, (5, 6, 7))}}}
    assert result["components"] == [] and result["not_covered"] == {}
    assert not [name for name in result["summary"]["incomplete"] if "source" in name]


@pytest.mark.parametrize("more", [{}, {"lib/clean-1.0.jar": CLEAN}])
def test_it_is_told_beside_a_jar_that_is_not_built_from_it(tmp_path, more):
    assert imported(scanned(tmp_path, SOURCE | more)) == IMPORTED


OWN = {"com/acme/shop/model/Order.class": make_class("com/acme/shop/model/Order")}


@pytest.mark.parametrize("more", [
    {"app.jar": make_jar("com.acme", "shop", "1", OWN)}, {"app.jar": make_zip({f"BOOT-INF/classes/{at}": data for at, data in OWN.items()})},
    {"app.war": make_zip({f"WEB-INF/classes/{at}": data for at, data in OWN.items()})}, {f"classes/{at}": data for at, data in OWN.items()},
    {"app.jar": make_zip({f"META-INF/versions/11/{at}": data for at, data in OWN.items()})}])
@pytest.mark.parametrize("args", [(), ("--no-reachability",)])
def test_it_is_not_told_where_one_of_its_own_packages_was_built(tmp_path, more, args):
    assert scanned(tmp_path, SOURCE | more, *args)["source_only"] == {}


def test_it_is_not_told_where_nothing_that_it_imports_is_missing(tmp_path):
    """Nor if that is only what an application server has."""
    there = {"lib/all.jar": make_zip({f"{name.replace('.', '/')}/A.class": make_class(f"{name.replace('.', '/')}/A") for name in IMPORTED})}
    assert scanned(tmp_path, SOURCE | there, name="a")["source_only"] == {}
    servlet = {"src/com/acme/shop/Web.java": "package com.acme.shop;\nimport javax.servlet.Servlet;\nimport jakarta.ws.rs.GET;\nclass Web { }\n"}
    assert scanned(tmp_path, SOURCE | there | servlet, name="b")["source_only"] == {}
    assert imported(scanned(tmp_path, SOURCE | servlet, name="c")) == [*IMPORTED[:1], "jakarta.ws.rs", "javax.servlet", *IMPORTED[1:]]


def test_the_package_of_a_class_is_the_one_it_states(tmp_path):
    """Where in the path of its file that begins is not told, and a name of one part is in many."""
    shop = {"src/entity/Order.java": "package entity;\nimport org.quartz.Job;\nclass Order { }\n"}
    assert imported(scanned(tmp_path, shop | {"other/com/vendor/entity/A.class": make_class("com/vendor/entity/A")}, name="a")) == ["org.quartz"]
    assert imported(scanned(tmp_path, shop | {"other/entity/A.class": b"", "other/entity/B.class": b"\xca\xfe\xba\xbe\0\0\0\x34\0\x09\1"}, name="b")) == ["org.quartz"]
    # One whose end is missing says what it is called, and was not built so.
    assert imported(scanned(tmp_path, shop | {"other/entity/Order.class": make_class("entity/Order")[:-20]}, name="e")) == ["org.quartz"]
    both = make_zip({"bin/entity/A.class": make_class("other/A"), "bin/entity/Order.class": make_class("entity/Order")})
    assert scanned(tmp_path, shop | {"all.zip": both}, name="d")["source_only"] == {}
    built = {"bin/A.class": b"", "bin/Order.class": make_class("entity/Order", strings=("x" * 50000, "y" * 50000)), "bin/Z.class": make_class("other/Z")}
    assert scanned(tmp_path, shop | built, name="c")["source_only"] == {}


@pytest.mark.parametrize("file, data", [("gradle.properties", "version=1"), ("settings.gradle", "rootProject.name = 'app'"), ("lerna.json", "{}"), ("pnpm-workspace.yaml", "packages:\n  - web\n")])
def test_a_file_that_asks_for_nothing_is_no_build_file(tmp_path, file, data):
    result = scanned(tmp_path, SOURCE | {"web/src/a.vue": PAGE, file: data})
    assert list(result["source_only"]) == ["Java", "npm"] and result["not_covered"] == {}


@pytest.mark.parametrize("folder, is_at_hand", [("tests", False), ("examples/one", False), ("tests/vendor", False), ("vendor", True), ("build/generated-sources/x", True)])
def test_source_of_others_is_at_hand_and_that_of_tests_is_not(tmp_path, folder, is_at_hand):
    source = SOURCE | {f"{folder}/com/alibaba/fastjson/A.java": "package com.alibaba.fastjson;\nclass A { }\n"}
    assert imported(scanned(tmp_path, source)) == IMPORTED[is_at_hand:]


@pytest.mark.parametrize("at", ["pom.xml", "src/build.gradle", "src/com/ivy.xml", "build.gradle.kts", "MODULE.bazel", "project.clj"])
def test_a_project_with_a_build_file_is_told_of_as_before(tmp_path, at):
    content = "<project><artifactId>shop</artifactId></project>" if at.endswith("xml") else ""
    result = scanned(tmp_path, SOURCE | {at: content})
    assert (result["source_only"] == {}) is (at != "src/com/ivy.xml")       # the last is no folder above where the packages begin


def test_a_package_can_be_written_as_a_class_is(tmp_path):
    source = {"src/acme/soft/PDF/web/Page.java": "package acme.soft.PDF.web;\nimport acme.soft.PDF.model.Sheet;\nimport com.vendor.SDK.api.Client;\nimport org.quartz.Job;\nclass Page { }\n",
              "src/acme/soft/PDF/model/Sheet.java": "package acme.soft.PDF.model;\npublic class Sheet { }\n"}
    assert imported(scanned(tmp_path, source, name="a")) == ["com.vendor", "org.quartz"]
    library = {"com/vendor/SDK/api/Client.class": make_class("com/vendor/SDK/api/Client")}
    assert imported(scanned(tmp_path, source | {"lib/sdk.jar": make_zip(library)}, name="b")) == ["org.quartz"]
    assert imported(scanned(tmp_path, source | {f"sdk/{at}": data for at, data in library.items()}, name="c")) == ["org.quartz"]
    built = {"acme/soft/PDF/web/Page.class": make_class("acme/soft/PDF/web/Page")}
    assert scanned(tmp_path, source | {"app.jar": make_zip(built)}, name="d")["source_only"] == {}


def test_each_folder_that_packages_begin_in_is_judged_by_itself(tmp_path):
    other = {"jobs/java/com/acme/jobs/Run.java": "package com.acme.jobs;\nimport org.quartz.Job;\nimport com.acme.shop.model.Order;\nclass Run { }\n"}
    result = scanned(tmp_path, SOURCE | other | {"app.jar": make_jar("com.acme", "shop", "1", OWN)})
    assert result["source_only"]["Java"] == {"folders": {"app/jobs/java": 1}, "imports": {
        "org.quartz": {"files": 1, "first": "app/jobs/java/com/acme/jobs/Run.java:2"}}}


@pytest.mark.parametrize("folder", ["src/test/java", "examples/one", "node_modules/x", "vendor/x", "src/main/resources/archetype-resources", "docs", "templates/java"])
def test_code_that_is_none_of_the_deliverys_own_is_not_told(tmp_path, folder):
    of_java = {f"{folder}/{at.removeprefix('src/')}": text for at, text in SOURCE.items()}
    assert scanned(tmp_path, of_java | {f"{folder}/a.vue": PAGE})["source_only"] == {}


@pytest.mark.parametrize("asked", ["pkg/a;b", "pkg/file.svg?x=a;b"])
def test_what_is_asked_for_in_a_package_can_have_a_semicolon(asked):
    assert list(script(f"import '{asked}'")) == ["pkg"]


def test_a_class_whose_constants_all_name_one_text_takes_the_time_of_its_size():
    text, count = b"b/" + b"A" * 60000, 3000
    data = b"".join([b"\xca\xfe\xba\xbe\0\0\0\x34", struct.pack(">H", count + 2), b"\x01", struct.pack(">H", len(text)), text, b"\x07\0\x01" * count,
                     struct.pack(">HHHH", 0x21, 2, 0, count), b"".join(struct.pack(">H", 2 + at) for at in range(count)), b"\0" * 6])
    tracemalloc.start()
    try:
        assert classfile.outline(data).name == text.decode()
        assert tracemalloc.get_traced_memory()[1] < 20 << 20
    finally:
        tracemalloc.stop()


def test_a_package_can_be_called_like_a_folder_of_examples(tmp_path):
    result = scanned(tmp_path, {"src/com/acme/template/docs/A.java": "package com.acme.template.docs;\nimport org.quartz.Job;\nclass A { }\n"})
    assert result["source_only"]["Java"]["folders"] == {"app/src": 1}


@pytest.mark.parametrize("damaged", [b"PK\x03\x04broken", make_zip({"a/A.class": CLEAN, "b.txt": b"b" * 500})[:-30]])
def test_source_after_a_jar_that_cannot_be_read_is_told(damaged, tmp_path):
    result = scanned(tmp_path, {"all.zip": make_zip({"a.jar": damaged} | SOURCE | {"web/a.vue": PAGE})})
    assert set(result["source_only"]) == {"Java", "npm"} and result["warnings"]


def test_source_in_a_jar_or_left_out_is_not_told(tmp_path):
    jar = {"com/acme/shop/Service.java": SERVICE, "static/b.js": "import Vue from 'vue'\n", "more.zip": make_zip(SOURCE | {"web/src/a.vue": PAGE})}
    assert scanned(tmp_path, {"lib/shop-sources.jar": make_zip(jar), "lib/a.vue": "<template/>"}, name="a")["source_only"] == {}
    beside = make_zip({"x.jar": CLEAN, "x.jar!/a.vue": PAGE})       # a folder that is called so
    assert imported(scanned(tmp_path, {"all.zip": beside}, name="d"), "npm") == ["vue"]
    assert scanned(tmp_path, SOURCE, "--exclude", "*/src/*", name="b")["source_only"] == {}
    assert scanned(tmp_path, {"shop.zip": make_zip(SOURCE)}, name="c")["source_only"]["Java"]["folders"] == {"c/shop.zip!/src": 2}


@pytest.mark.parametrize("args", [(), ("--no-reachability",)])
def test_in_a_container_image_it_is_told_as_in_a_folder(tmp_path, args):
    def images(name, files):
        return scanned(tmp_path, {"app.tar": make_image([{f"opt/{at}": data if isinstance(data, bytes) else data.encode() for at, data in files.items()}])}, *args, name=name)
    told = images("a", SOURCE | {"web/src/a.vue": PAGE})["source_only"]
    assert [(ecosystem, list(one["folders"].values()), len(one["imports"])) for ecosystem, one in told.items()] == [("Java", [2], 3), ("npm", [1], 1)]
    assert images("b", SOURCE | {f"classes/{at}": data for at, data in OWN.items()})["source_only"] == {}


def test_a_front_end_without_a_list_of_its_packages_is_told(tmp_path):
    result = scanned(tmp_path, {"web/src/views/a.vue": PAGE, "web/src/main.js": "import ElementUI from 'element-ui'\nimport Vue from 'vue'\n"})
    assert result["source_only"] == {"npm": {"folders": {"app/web/src": 2}, "imports": {
        "element-ui": {"files": 1, "first": "app/web/src/main.js:1"}, "vue": {"files": 2, "first": "app/web/src/main.js:2"}}}}


def test_scripts_beside_typescript_are_told_though_this_imports_no_package(tmp_path):
    files = {"web/a.ts": "export const n: number = 1\n", "web/b.js": "import Vue from 'vue'\n"}
    assert scanned(tmp_path, files)["source_only"]["npm"] == {"folders": {"app/web": 2}, "imports": {"vue": {"files": 1, "first": "app/web/b.js:1"}}}


def test_a_path_of_many_folders_takes_no_memory_for_each():
    sources = Sources()
    sources.take(at := "app/" + "a/" * 30000 + "b.ts", b"import 'vue'")
    sources.take("app/" + "a/" * 30000 + "B.java", b"package p; import q.C;")
    tracemalloc.start()
    try:
        told = sources.found({"app/b"}, {"app/b", "other"}, list)
        assert tracemalloc.get_traced_memory()[1] < 20 << 20
    finally:
        tracemalloc.stop()
    assert told["npm"]["imports"]["vue"]["first"] == f"{at}:1" and list(told["Java"]["imports"]) == ["q"]
    assert not sources.found({"app/a/a"}, {"app"}, list) and len(sources.found({"app/a/aa"}, {"ap"}, list)) == 2


@pytest.mark.parametrize("more", [
    {"package.json": '{"dependencies": {"vue": "2"}}'}, {"web/package.json": "{}"}, {"web/package-lock.json": "{}"}, {"web/yarn.lock": ""},
    {"web/node_modules/vue/package.json": '{"name": "vue", "version": "2.6.10"}'}, {"web/deno.json": "{}"}])
def test_a_front_end_with_one_is_not(tmp_path, more):
    assert scanned(tmp_path, {"web/src/a.vue": PAGE} | more)["source_only"] == {}


def test_scripts_that_a_page_loads_as_they_are_say_nothing(tmp_path):
    page = {"site/index.html": "<script type=module src=main.js></script>", "site/main.js": "import { html } from 'lit'\n"}
    assert scanned(tmp_path, page | {"site/film.ts": b"G@\0\x10\0\0" * 500, "site/de.ts": "<?xml version='1.0'?><TS></TS>"})["source_only"] == {}


# ---- where it is told ----

def test_every_output_says_it_and_no_exit_status_changes(tmp_path, capsys):
    """The jar has nothing against it, so that a gate passes, and its log says what it says nothing about."""
    files = SOURCE | {"web/src/a.vue": PAGE, "lib/clean-1.0.jar": CLEAN}
    result = scanned(tmp_path, files)
    shown = capsys.readouterr().out
    line = ("the libraries of 2 Java source files whose own classes were not found", "the packages of 1 front-end source file without a package.json or a lock file")
    assert f"NOT KNOWN    {line[0]}: they import com.alibaba.fastjson and 2 more (see warnings, and source_only in binwitness.json)" in shown
    assert f"NOT KNOWN    {line[1]}: they import vue (" in shown
    assert [(gap.kind, gap.count, gap.what) for gap in coverage.gaps(result) if gap.name == "source_only"] == [
        (coverage.NOT_KNOWN, 2, line[0]), (coverage.NOT_KNOWN, 1, line[1])]
    assert sum("com.alibaba.fastjson" in warning or "vue" in warning for warning in result["warnings"]) == 2
    out = tmp_path / "app-out"
    for name in ("sbom.cdx.json", "sbom.spdx.json"):
        text = (out / name).read_text("utf-8")
        assert all(one in text for one in line) and "vue@" not in text and "fastjson@" not in text, name
    with (out / "vulnerabilities.csv").open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.reader(file))
    assert all(any(one in cell for row in rows[1:] for cell in row) for one in line) and len({len(row) for row in rows}) == 1
    for language, words in (("en", line[0]), ("zh-CN", "2 个 Java 源文件所用的库")):
        assert cli.main(["report", str(out), "--lang", language, "-o", str(tmp_path / language)]) == 0
        page = (tmp_path / language / "report.html").read_text("utf-8")
        assert ".:" not in page and "。：" not in page
        assert f"{words[1:]}" in page and "app/src/com/acme/shop/Service.java:5" in page and "app/web/src/a.vue:3" in page


def test_nothing_else_of_the_result_changes_with_it_and_no_service_is_asked(tmp_path):
    def rest(result):
        return {key: value for key, value in result.items() if key not in ("source_only", "warnings", "warnings_coded", "started", "finished", "inputs", "identity")}
    jar = {"lib/clean-1.0.jar": CLEAN}
    with_source = scanned(tmp_path, jar | SOURCE | {"web/src/a.vue": PAGE})
    told = with_source["warnings"][:2]
    for at in (*SOURCE, "web/src/a.vue"):
        (tmp_path / "app" / at).unlink()
    without = scanned(tmp_path, jar)
    assert len(with_source["source_only"]) == 2 and rest(with_source) == rest(without)
    # The last of them counts the lookups.
    assert with_source["warnings"] == told + without["warnings"] and without["warnings"][-1].startswith("offline: ")


def test_a_report_of_source_alone_does_not_say_that_nothing_was_found(tmp_path):
    scanned(tmp_path, SOURCE)
    assert cli.main(["report", str(tmp_path / "app-out"), "-o", str(tmp_path / "page")]) == 0
    page = (tmp_path / "page" / "report.html").read_text("utf-8")
    assert "Not known: no component could be checked" in page and "No vulnerability was found" not in page


def test_a_comparison_says_that_what_is_gone_may_still_be_used(tmp_path):
    jar = {"lib/clean-1.0.jar": CLEAN}
    old, new = scanned(tmp_path, jar, name="old"), scanned(tmp_path, jar | SOURCE, name="new")
    of_it = "the libraries of 2 Java source files whose own classes were not found (new/src)"
    assert [note for note in compare_results(old, new)["notes"] if "source" in note] == [
        f"named by the new scan alone: {of_it}; a component that is gone may still be used there"]
    assert [note for note in compare_results(new, old)["notes"] if "source" in note] == [
        f"named by the old scan alone: {of_it}; what the new scan finds may have been used there before"]
    assert not [note for note in compare_results(new, new)["notes"] if "source" in note]
    assert [(one["kind"], one["old"], one["new"]) for one in compare_results(old, new)["not_recognised"]] == [("source_only", 0, 2)]
    moved = scanned(tmp_path, jar | {f"shop-1.0/{at}": text for at, text in SOURCE.items()}, name="x"), scanned(
        tmp_path, jar | {f"shop-1.1/{at}": text for at, text in SOURCE.items()}, name="y")
    assert not [note for note in compare_results(*moved)["notes"] if "source" in note]
    del old["source_only"]          # as of a version before 1.22.0
    assert [(one["kind"], one["old"], one["new"]) for one in compare_results(old, new)["not_recognised"]] == [("source_only", None, 2)]
