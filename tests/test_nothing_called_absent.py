"""Every kind of search is asked for all that a delivery has, as unpacking it shows, and for what it does not have: what is
there is found, or the answer says that not all was read."""
import hashlib
import io
import json
import posixpath
import re
import warnings
import zipfile

import pytest

from binwitness import codesearch
from binwitness.codestore import CodeStore
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip

_number = iter(range(10_000))


def word() -> str:
    """One that is nowhere else."""
    return f"kvolt{next(_number):04d}q"


def holding(name: str, **more) -> bytes:
    """A class with a string, a type and a call that no other has."""
    mark = word()
    return make_class(name, strings=(mark,), new=(f"org/{mark}/Made",), virtual=((f"org/{mark}/Called", "run"),), **more)


def with_twice(jar: bytes, name: str, *contents: bytes) -> bytes:
    """The jar with several entries of one name, as a careless build leaves them."""
    buffer = io.BytesIO(jar)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buffer, "a") as archive:
            for content in contents:
                archive.writestr(name, content)
    return buffer.getvalue()


def text(comment: str = "#") -> str:
    return f"{comment} {word()}\n"


def published() -> dict[str, bytes]:
    code = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra={
        "org/vulnlib/Parser.class": holding("org/vulnlib/Parser"),
        "META-INF/versions/11/org/vulnlib/Parser.class": holding("org/vulnlib/Parser"),
        "org/vulnlib/defaults.properties": f"depth={word()}\n", "org/vulnlib/page.css": text(), "assets/page.html": text()})
    code = with_twice(code, "org/vulnlib/Twice.class", holding("org/vulnlib/Twice"), holding("org/vulnlib/Twice"))
    pages = make_jar("org.webjars", "pages-ui", "2.0.0", extra={
        f"META-INF/resources/webjars/pages-ui/2.0.0/{name}": text() for name in ("index.css", "index.html", "logo.svg", "names.json")})
    return {"org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0": code, "org/webjars/pages-ui/2.0.0/pages-ui-2.0.0": pages}


def delivery(libraries: dict[str, bytes]) -> dict:
    own = make_jar("com.acme", "yard-app", "1.0", extra={
        "com/acme/yard/Alpha.class": holding("com/acme/yard/Alpha", main=True),
        "META-INF/versions/11/com/acme/yard/Alpha.class": holding("com/acme/yard/Alpha"),
        "META-INF/versions/17/com/acme/yard/Alpha.class": holding("com/acme/yard/Alpha"),
        "META-INF/versions/17/com/acme/yard/Later.class": holding("com/acme/yard/Later"),
        "META-INF/maven/com.acme/yard-app/pom.xml": f"<project><!-- {word()} --></project>",
        "application.properties": f"yard.depth={word()}\n", "yard/template.ftl": text(), "yard/logo.svg": text(),
        "package.json": json.dumps({"name": word()}), "requirements.txt": text()})
    own = with_twice(own, "com/acme/yard/Beta.class", holding("com/acme/yard/Beta"), holding("com/acme/yard/Beta"))
    packed = make_jar(extra={
        "META-INF/MANIFEST.MF": f"Manifest-Version: 1.0\r\nStart-Class: com.acme.yard.Gamma\r\nX-Note: {word()}\r\n\r\n",
        "org/springframework/boot/loader/JarLauncher.class": holding("org/springframework/boot/loader/JarLauncher"),
        "BOOT-INF/classes/com/acme/yard/Gamma.class": holding("com/acme/yard/Gamma", main=True),
        "com/acme/yard/Gamma.class": holding("com/acme/yard/Gamma"),
        "BOOT-INF/classes/application.yml": f"yard:\n  width: {word()}\n",
        "BOOT-INF/classes/static/yard.css": text(),
        "BOOT-INF/lib/inner-1.0.jar": make_jar(extra={"com/acme/inner/Delta.class": holding("com/acme/inner/Delta"),
                                                      "inner.properties": f"inner={word()}\n"})})
    war = make_zip({
        "WEB-INF/web.xml": f"<web-app><display-name>{word()}</display-name></web-app>",
        "WEB-INF/classes/com/acme/web/Epsilon.class": holding("com/acme/web/Epsilon"),
        "WEB-INF/classes/web.properties": f"web.depth={word()}\n", "WEB-INF/classes/package.json": json.dumps({"name": word()}),
        "WEB-INF/lib/vulnlib-1.0.0.jar": libraries["org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0"],
        "META-INF/maven/com.acme/yard-web/pom.properties": f"#{word()}\ngroupId=com.acme\nartifactId=yard-web\nversion=1.0\n",
        "META-INF/maven/com.acme/yard-web/pom.xml": f"<project><!-- {word()} --></project>",
        "META-INF/MANIFEST.MF": f"Manifest-Version: 1.0\r\nX-Note: {word()}\r\n\r\n", "META-INF/context.xml": f"<Context path='{word()}'/>",
        "index.jsp": text(), "styles/yard.css": text(), "package.json": json.dumps({"name": word()})})
    return {**{f"yard/lib/{path.rpartition('/')[2]}.jar": data for path, data in libraries.items()},
            "yard/lib/yard-app-1.0.jar": own, "yard/yard-boot-1.0.jar": packed, "yard/webapps/yard.war": war,
            "yard/classes/com/acme/loose/Zeta.class": holding("com/acme/loose/Zeta"),
            "yard/old/classes/com/acme/loose/Zeta.class": holding("com/acme/loose/Zeta"),
            "yard/classes/loose.xml": f"<loose name='{word()}'/>",
            "yard/conf/yard.yml": f"server:\n  name: {word()}\n", "yard/conf/tool.toml": text(), "yard/conf/pom.xml": f"<project><!-- {word()} --></project>",
            "yard/bin/start.sh": f"#!/bin/sh\n{text()}", "yard/README.md": text(), "yard/docs/guide.html": text(),
            "yard/bin/yard": f"#!/usr/bin/env bash\nexec java -Dyard.password={word()} -jar yard.jar\n", "yard/bin/yard.cmd": text("rem"),
            "yard/bin/yard.vmoptions": f"-Dyard.vm={word()}\n", "yard/.env.production": f"YARD_TOKEN={word()}\n",
            "yard/Dockerfile": f"FROM scratch\nENV YARD={word()}\n", "yard/conf/application.yml.example": f"yard:\n  sample: {word()}\n",
            "yard/data/far/away.xml": f"<far name='{word()}'/>", "yard/data/table.dat": text(), "yard/data/NOTES": text()}


def unpacked(data: bytes, inside: tuple[str, ...] = ()):
    """(the archives it is in, name, content) of every file."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            content = archive.read(info)
            yield inside, info.filename, content
            if info.filename.endswith((".jar", ".war")):
                yield from unpacked(content, (*inside, info.filename))


@pytest.fixture(scope="module")
def yard(tmp_path_factory):
    folder = tmp_path_factory.mktemp("yard")
    libraries = published()
    whole = make_zip(delivery(libraries))
    (folder / "yard-1.0.zip").write_bytes(whole)
    transport = ScriptedTransport({
        **{f"/{path}.jar.sha1": f"{hashlib.sha1(data).hexdigest()}  x.jar".encode() for path, data in libraries.items()},
        "solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
        "api.osv.dev/v1/querybatch": lambda method, url, body: {"results": [{} for _ in json.loads(body)["queries"]]}})
    result = scan([folder / "yard-1.0.zip"], Net(cache_dir=folder / "cache", transport=transport),
                  Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None, code_dir=folder / "out" / "code")
    write_all(result, folder / "out")
    return CodeStore.of_scan(folder / "out", result), [
        (inside, name, content) for inside, name, content in unpacked(whole)]


def unit_of(inside: tuple[str, ...]) -> str | None:
    """The library that a file is in; None for the application's."""
    jar = posixpath.basename(inside[-1]) if inside else ""
    return jar if jar.startswith(("vulnlib", "pages-ui")) else None


# ---- what there is

MARKS = re.compile(rb"kvolt\d{4}q")
# What a search of the settings does not read, and says so.
NO_SETTINGS = (".css", ".html", ".jsp", ".svg", ".md", ".ftl", ".txt", ".dat", "NOTES")


def search(store, kind, query, unit=None):
    return codesearch.search(store, kind, query, unit)


def test_every_file_is_found_by_its_name_and_by_its_path(yard):
    store, files = yard
    missed = [(inside, name) for inside, name, _ in files for query in (posixpath.basename(name), name)
              if not search(store, "file", query, unit_of(inside)).found]
    assert len(files) > 60 and not missed


@pytest.mark.parametrize("kind, asked", [("string", "{}"), ("type", "org.{}.Made"), ("call", "org.{}.Called.run")])
def test_what_any_copy_of_a_class_has_is_found(yard, kind, asked):
    store, files = yard
    marks = [(inside, name, mark.decode()) for inside, name, content in files if name.endswith(".class") for mark in set(MARKS.findall(content))]
    assert len(marks) > 15
    # Asked in the application, the launcher that Spring Boot puts into the jar is a library's.
    missed = []
    for inside, name, mark in marks:
        answers = [search(store, kind, asked.format(mark), unit) for unit in (unit_of(inside), "libraries")]
        if not any(answer.found for answer in answers):
            missed.append((inside, name))
        elif not answers[0].found and not unit_of(inside):
            assert "/loader/" in name
    assert not missed


def test_a_copy_that_java_does_not_load_is_told_as_such(yard):
    store, files = yard
    shown = {}
    for inside, name, content in files:
        if name.endswith("yard/Beta.class") or name.endswith("vulnlib/Twice.class"):
            mark, = set(MARKS.findall(content))
            hit, = search(store, "string", mark.decode(), unit_of(inside)).hits
            shown.setdefault((*inside, name), []).append(bool(hit.get("shadowed")))
    assert shown and all(sorted(copies) == [False, True] for copies in shown.values())


def test_a_setting_is_found_or_its_kind_of_file_is_told(yard):
    store, files = yard
    read = 0
    for inside, name, content in files:
        if name.endswith((".class", ".jar", ".war")) or unit_of(inside):
            continue
        for mark in {mark.decode() for mark in MARKS.findall(content)}:
            answer = search(store, "config", mark)
            if name.endswith(NO_SETTINGS):
                extension = posixpath.splitext(name)[1]
                assert not answer.found and answer.other_files["kinds"][extension]
                assert any((extension or "without an extension") in note for note in answer.notes)
            else:
                read += 1
                assert answer.found, name
    assert read > 20


# ---- what there is not

WAR = "yard-1.0.zip!/yard/webapps/yard.war"


@pytest.mark.parametrize("unit", [None, "libraries", "yard-app-1.0.jar", "vulnlib-1.0.0.jar", "pages-ui-2.0.0.jar", WAR])
@pytest.mark.parametrize("kind, query", [("string", "nowhere-at-all"), ("type", "org.nowhere.Klass"), ("class", "Nowhere"),
                                         ("file", "nowhere.txt"), ("config", "nowhere")])
def test_an_answer_that_there_is_none_has_read_something(yard, kind, query, unit):
    store, _ = yard
    try:
        answer = search(store, kind, query, unit)
    except codesearch.SearchRefused:
        assert kind == "config" and unit and "yard" not in unit
        return
    assert not answer.found and (answer.classes or answer.files or not answer.complete)
    if unit in (None, "yard-app-1.0.jar", WAR):
        assert answer.complete, answer.gaps         # nothing of the application's own is left unread


def test_kinds_that_may_hold_settings_are_told_before_those_that_hold_none(yard):
    store, _ = yard
    note, = [note for note in search(store, "config", "nowhere").notes if "were not read" in note]
    assert "2 of kinds that may hold settings and that it does not know (1 .dat, 1 without an extension)" in note.replace(
        "1 without an extension, 1 .dat", "1 .dat, 1 without an extension")
    assert note.index(".dat") < note.index(".css")


def test_a_jar_that_nothing_was_read_of_is_no_ground_for_there_is_none(yard):
    """Of a jar of pages alone there is no class: that a search of its classes finds nothing says nothing."""
    store, _ = yard
    for kind, query in (("string", "nowhere"), ("call", "org.nowhere.Klass.run"), ("type", "org.nowhere.Klass")):
        answer = search(store, kind, query, "pages-ui-2.0.0.jar")
        assert not answer.complete and not answer.classes and not answer.files


def test_what_was_not_opened_may_have_a_library_in_it(yard, monkeypatch):
    store, _ = yard
    missing = {"unit": "", "kind": "archive", "name": "more.7z", "why": "not opened"}
    for kind, query in (("string", "nowhere"), ("call", "org.nowhere.Klass.run"), ("type", "org.nowhere.Klass"), ("class", "Nowhere")):
        before = search(store, kind, query, "libraries").gaps
        with monkeypatch.context() as patch:
            patch.setattr(store, "left_out", [*store.left_out, missing])
            patch.setattr(store, "searches", {})
            assert set(search(store, kind, query, "libraries").gaps) - set(before) == {("", "not opened")}, kind
            assert ("", "not opened") not in search(store, kind, query, "vulnlib-1.0.0.jar").gaps
