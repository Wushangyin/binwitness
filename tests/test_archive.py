import bz2
import gzip
import hashlib
import io
import json
import lzma
import random
import zipfile
from pathlib import Path

import pytest

from binwitness import archive
from binwitness.archive import Walker

from helpers import encrypted, make_image, make_jar, make_tar, make_zip, without_links
from test_parsing import listed_twice


def walk(tmp_path, name, data, **options):
    path = tmp_path / name
    path.write_bytes(data)
    walker = Walker(**options)
    return walker, [(item.kind, item.location) for item in walker.walk(path)]


def test_fat_jar_yields_itself_and_nested_libraries(tmp_path):
    library = make_jar("org.example", "lib", "1.0")
    app = make_zip({"BOOT-INF/lib/lib-1.0.jar": library, "BOOT-INF/classes/static/app.js": "x" * 2048})
    _, items = walk(tmp_path, "app.jar", app)
    assert items == [("jar", "app.jar"), ("jar", "app.jar!/BOOT-INF/lib/lib-1.0.jar"),
                     ("js", "app.jar!/BOOT-INF/classes/static/app.js")]


def test_a_library_listed_twice_over_the_same_data_is_walked_once(tmp_path):
    app = listed_twice(make_zip({"BOOT-INF/lib/lib-1.0.jar": make_jar("org.example", "lib", "1.0")}),
                       "BOOT-INF/lib/lib-1.0.jar")
    walker, items = walk(tmp_path, "app.jar", app)
    assert items == [("jar", "app.jar"), ("jar", "app.jar!/BOOT-INF/lib/lib-1.0.jar")]
    assert walker.warnings == []


def test_zip_in_zip_and_tar_in_zip(tmp_path):
    inner = make_tar({"service/lib/a-1.jar": make_jar()})
    bundle = make_zip({"deploy/service.tar": inner, "README.txt": "hello"})
    _, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == [("jar", "bundle.zip!/deploy/service.tar!/service/lib/a-1.jar")]


def test_image_applies_whiteouts_and_opaque_directories(tmp_path):
    image = make_image([
        {"app/": None, "app/lib/old-1.jar": make_jar(), "app/lib/kept-1.jar": make_jar(),
         "opt/tool/x-1.jar": make_jar()},
        {"app/lib/.wh.old-1.jar": b"", "opt/tool/.wh..wh..opq": b"", "opt/tool/y-1.jar": make_jar()},
    ])
    _, items = walk(tmp_path, "image.tar", image)
    assert sorted(loc for _, loc in items) == ["image.tar!/<example/app:1.0>/app/lib/kept-1.jar",
                                              "image.tar!/<example/app:1.0>/opt/tool/y-1.jar"]


def test_image_can_be_excluded_by_tag(tmp_path):
    image = make_image([{"app/a-1.jar": make_jar()}], tag="registry/other:2")
    _, items = walk(tmp_path, "image.tar", image, exclude=("*<registry/other:*>",))
    assert items == []


# What javac reads the platform API from: a zip of class files under a name that says nothing.
CT_SYM = make_zip({"META-INF/sym/rt.jar/java/lang/Object.class": b"\xca\xfe\xba\xbe"})


def test_java_runtime_jars_are_skipped(tmp_path):
    image = make_image([{"usr/lib/jvm/java-8/jre/lib/rt.jar": make_jar(),
                         "usr/lib/jvm/java-8/lib/ct.sym": CT_SYM,
                         "opt/openjdk-11/lib/jrt-fs.jar": make_jar(), "app/app-1.jar": make_jar()}])
    walker, items = walk(tmp_path, "image.tar", image)
    assert [loc.rsplit("/", 1)[1] for _, loc in items] == ["app-1.jar"]
    assert walker.skipped_runtime_jars == 2


def test_lockfiles_and_installed_packages(tmp_path):
    project = tmp_path / "web"
    (project / "node_modules" / "@scope" / "pkg" / "lib").mkdir(parents=True)
    (project / "package-lock.json").write_text("{}")
    (project / "node_modules" / "@scope" / "pkg" / "package.json").write_text("{}")
    (project / "node_modules" / "@scope" / "pkg" / "lib" / "package.json").write_text('{"type": "module"}')
    (project / "node_modules" / "@scope" / "pkg" / "index.js").write_text("x" * 4096)
    walker = Walker()
    items = sorted((i.kind, i.location) for i in walker.walk(project))
    assert items == [("lockfile", "web/package-lock.json"),
                     ("npm-package", "web/node_modules/@scope/pkg/package.json")]


def test_macos_metadata_and_corrupt_archives(tmp_path):
    # What version control keeps is no part of a delivery, in an archive as in a folder.
    bundle = make_zip({"__MACOSX/._a.zip": b"junk", "._b.jar": b"junk", "broken.zip": b"not a zip",
                       "app/.hg/store/00changelog.d": archive.ZSTD_MAGIC + b"\x60\x23\x07", ".git/a.zip": b"junk", "x/.svn/a.jar": b"junk"})
    walker, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == []
    assert len(walker.warnings) == 1 and "broken.zip" in walker.warnings[0]


def test_depth_limit(tmp_path):
    data = make_jar()
    for level in range(4):
        data = make_zip({f"level{level}.zip": data})
    walker, items = walk(tmp_path, "deep.zip", data, max_depth=3)
    assert items == [] and "nested deeper" in walker.warnings[0]


def test_scripts_of_installed_packages_are_read_for_what_may_be_packed_into_them(tmp_path):
    """Those of some size, which is not that of a module. One that no package.json tells of is looked up like any other."""
    files = {"node_modules/viewer/package.json": '{"name": "viewer", "version": "1.0.0"}', "node_modules/viewer/dist/viewer.js": "x" * 20_000,
             "node_modules/viewer/index.js": "x" * 4096, "node_modules/bare/bare.js": "x" * 4096}
    _, items = walk(tmp_path, "app.zip", make_zip(files))
    assert items == [("npm-package", "app.zip!/node_modules/viewer/package.json"),
                     ("npm-script", "app.zip!/node_modules/viewer/dist/viewer.js"), ("js", "app.zip!/node_modules/bare/bare.js")]
    assert walk(tmp_path, "app.zip", make_zip(files), scan_js=False)[1] == items[:1]


def test_lockfiles_that_packages_ship_inside_node_modules_are_not_the_projects(tmp_path):
    project = tmp_path / "web"
    for name in ("package-lock.json", "node_modules/.package-lock.json", "node_modules/left-pad/yarn.lock",
                 "node_modules/left-pad/package-lock.json", "node_modules/a/node_modules/.package-lock.json"):
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text("{}")
    items = sorted((i.kind, i.location) for i in Walker().walk(project))
    assert items == [("lockfile", "web/node_modules/.package-lock.json"), ("lockfile", "web/package-lock.json")]


def oci_layout(layers, name="example/app:1.0"):
    """An OCI image layout as ``docker buildx`` writes it: an index naming an image index, which lists the
    image for one platform and a build attestation."""
    blobs = {}

    def blob(content):
        data = content if isinstance(content, bytes) else json.dumps(content).encode()
        digest = hashlib.sha256(data).hexdigest()
        blobs[f"blobs/sha256/{digest}"] = data
        return f"sha256:{digest}"

    image = blob({"schemaVersion": 2, "config": {"digest": blob({})},
                  "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                              "digest": blob(gzip.compress(make_tar(layer)))} for layer in layers]})
    attestation = blob({"schemaVersion": 2, "layers": [{"mediaType": "application/vnd.in-toto+json",
                                                         "digest": blob(b"{}")}]})
    platforms = blob({"schemaVersion": 2, "manifests": [
        {"digest": image, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
        {"digest": attestation, "platform": {"os": "unknown", "architecture": "unknown"},
         "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}]})
    return {"oci-layout": '{"imageLayoutVersion": "1.0.0"}', **blobs,
            "index.json": json.dumps({"schemaVersion": 2, "manifests": [
                {"digest": platforms, "annotations": {"io.containerd.image.name": name}}]})}


OCI_LAYERS = [{"app/lib/old-1.jar": make_jar(), "app/lib/kept-1.jar": make_jar()}, {"app/lib/.wh.old-1.jar": b""}]


def test_oci_image_layout_in_a_tarball(tmp_path):
    walker, items = walk(tmp_path, "image.tar", make_tar(oci_layout(OCI_LAYERS)))
    assert items == [("jar", "image.tar!/<example/app:1.0 (linux/arm64/v8)>/app/lib/kept-1.jar")]
    assert walker.warnings == []


def test_oci_image_layout_in_a_directory(tmp_path):
    root = tmp_path / "layout"
    for name, data in oci_layout(OCI_LAYERS).items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data.encode() if isinstance(data, str) else data)
    items = [(i.kind, i.location) for i in Walker().walk(root)]
    assert items == [("jar", "layout/<example/app:1.0 (linux/arm64/v8)>/app/lib/kept-1.jar")]


def test_plugins_and_resource_adapters_are_opened_like_jars(tmp_path):
    plugin = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n", "WEB-INF/lib/a-1.jar": make_jar()})
    adapter = make_zip({"META-INF/ra.xml": "<connector/>", "b-1.jar": make_jar()})
    bundle = make_zip({"plugins/git.hpi": plugin, "plugins/old.jpi": plugin,
                       "app.ear": make_zip({"adapter.rar": adapter, "fake.rar": b"neither"})})
    walker, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == [("jar", "bundle.zip!/plugins/git.hpi"), ("jar", "bundle.zip!/plugins/git.hpi!/WEB-INF/lib/a-1.jar"),
                     ("jar", "bundle.zip!/plugins/old.jpi"), ("jar", "bundle.zip!/plugins/old.jpi!/WEB-INF/lib/a-1.jar"),
                     ("jar", "bundle.zip!/app.ear!/adapter.rar"), ("jar", "bundle.zip!/app.ear!/adapter.rar!/b-1.jar")]
    assert walker.warnings == ["bundle.zip!/app.ear!/fake.rar: neither a RAR archive nor a resource adapter (zip), "
                               "skipped"]


def test_an_extension_of_a_browser_or_an_editor_is_opened(tmp_path):
    held = make_zip({"extension/node_modules/a/package.json": "{}"})
    walker, items = walk(tmp_path, "bundle.zip", make_zip({"a.vsix": held, "b.xpi": held, "c.crx": b"Cr24\3\0\0\0" + held}))
    assert items == [("npm-package", f"bundle.zip!/{name}!/extension/node_modules/a/package.json")
                     for name in ("a.vsix", "b.xpi", "c.crx")]
    assert not walker.warnings


def test_archives_under_unknown_names_are_recognised_by_their_content(tmp_path):
    bundle = make_zip({"payload.bin": make_zip({"lib/c-1.jar": make_jar()}),
                       "classes.dat": make_jar(extra={"org/example/Main.class": b"\xca\xfe\xba\xbe"}),
                       "backup.data": gzip.compress(make_tar({"lib/d-1.jar": make_jar()})),
                       "notes.txt": make_zip({"e-1.jar": make_jar()}), "libc.so.6": make_zip({"f-1.jar": make_jar()})})
    _, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == [("jar", "bundle.zip!/payload.bin!/lib/c-1.jar"), ("jar", "bundle.zip!/classes.dat"),
                     ("jar", "bundle.zip!/backup.data!/lib/d-1.jar")]


def test_links_in_the_named_directory_are_followed_and_each_directory_walked_once(tmp_path):
    real = tmp_path / "real" / "lib"
    real.mkdir(parents=True)
    (real / "a-1.jar").write_bytes(make_jar())
    root = tmp_path / "app"
    root.mkdir()
    try:
        (root / "again").symlink_to(real, target_is_directory=True)
        (root / "lib").symlink_to(real, target_is_directory=True)
        (root / "loop").symlink_to(root, target_is_directory=True)
        (root / "b-1.jar").symlink_to(real / "a-1.jar")
        (root / "gone.jar").symlink_to(tmp_path / "missing.jar")
    except OSError:
        without_links()
    walker = Walker()
    assert [i.location for i in walker.walk(root)] == ["app/b-1.jar", "app/again/a-1.jar"]
    assert walker.warnings == ["app/gone.jar: broken symbolic link, skipped"]


def deflated(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as target:
        for name, data in entries.items():
            target.writestr(name, data)
    return buffer.getvalue()


def test_entries_that_expand_a_hundredfold_are_skipped_as_bombs(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "SPOOL_SIZE", 1024)
    zeros = b"\0" * 200_000
    bundle = deflated({"inner.zip": deflated({"zeros.bin": zeros}) + zeros, "lib/a-1.jar": make_jar(),
                       "layers.tar.gz": gzip.compress(make_tar({"zeros.bin": zeros}))})
    walker, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == [("jar", "bundle.zip!/lib/a-1.jar")]
    assert [w.split(": ", 1)[0] for w in walker.warnings] == ["bundle.zip!/inner.zip", "bundle.zip!/layers.tar.gz"]
    assert all("decompression bomb" in w for w in walker.warnings)


def test_large_entries_are_read_from_a_temporary_file_removed_afterwards(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "SPOOL_SIZE", 64)
    jar = make_jar("org.example", "lib", "1.0")
    path = tmp_path / "bundle.zip"
    path.write_bytes(make_zip({"lib/lib-1.0.jar": jar}))
    seen = [(item.location, item.source, item.read() == jar) for item in Walker().walk(path)]
    assert [(location, same) for location, _, same in seen] == [("bundle.zip!/lib/lib-1.0.jar", True)]
    assert isinstance(seen[0][1], Path) and not seen[0][1].exists()


def test_jars_of_a_java_installation_found_by_its_release_file_are_skipped(tmp_path):
    bundle = make_zip({"opt/runtime/release": "JAVA_VERSION=\"17\"", "opt/runtime/lib/modules": b"",
                       "opt/runtime/lib/ct.sym": CT_SYM,
                       "opt/runtime/lib/jrt-fs.jar": make_jar(), "app/app-1.jar": make_jar()})
    walker, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == [("jar", "bundle.zip!/app/app-1.jar")] and walker.skipped_runtime_jars == 1
    root = tmp_path / "dist"
    for name in ("runtime/release", "runtime/bin/java", "runtime/lib/ct.sym", "runtime/lib/jrt-fs.jar",
                 "app/app-1.jar"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(CT_SYM if name.endswith(".sym") else make_jar() if name.endswith(".jar") else b"")
    walker = Walker()
    assert [i.location for i in walker.walk(root)] == ["dist/app/app-1.jar"] and walker.skipped_runtime_jars == 1


def test_a_jar_in_a_java_installation_that_is_not_known_to_be_its_own_is_told_apart(tmp_path):
    """bcprov in jre/lib/ext is what the application's cryptography runs on."""
    image = make_image([{"usr/lib/jvm/java-8/jre/lib/rt.jar": make_jar(), "usr/lib/jvm/java-8/jre/lib/ext/bcprov-1.jar": make_jar(),
                         "opt/runtime/release": "", "opt/runtime/bin/java": "", "opt/runtime/lib/vendor-crypto.jar": make_jar()}])
    walker, items = walk(tmp_path, "image.tar", image)
    assert [(kind, at.rsplit("/", 1)[1]) for kind, at in items] == [("runtime-jar", "bcprov-1.jar"), ("runtime-jar", "vendor-crypto.jar")]
    assert walker.skipped_runtime_jars == 1


def test_a_jar_in_a_java_installation_is_looked_into_like_any_other(tmp_path):
    agent = make_zip({"BOOT-INF/lib/inner-1.jar": make_jar(), "com/corp/Agent.class": b"\xca\xfe\xba\xbe"})
    image = make_image([{"opt/jdk/jre/lib/rt.jar": make_jar(), "opt/jdk/jre/lib/ext/agent.jar": agent,
                         "opt/jdk/jre/lib/ext/broken.jar": b"no zip" * 9}])
    walker, items = walk(tmp_path, "image.tar", image)
    assert [(kind, at.rsplit("/", 1)[1]) for kind, at in items] == [
        ("runtime-jar", "agent.jar"), ("jar", "inner-1.jar"), ("runtime-jar", "broken.jar")]
    assert [at.rsplit("/", 1)[1] for at in walker.not_read] == ["broken.jar"] and list(walker.not_opened) == walker.not_read


SELF_EXTRACTING = b"#!/bin/sh\nexit 0\n" + b"\x1f\x8b\0\0junk" * 200000
PYTHON_PROGRAM = b"\x7fELF" + b"\0" * 2_000_000 + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"\0" * 16 + b"libpython3.12.so"


@pytest.mark.parametrize("name, data, holds", [
    ("setup.deb", b"\x21<arch>\ndebian-binary\0", "archive"), ("install.sh", SELF_EXTRACTING, "archive"), ("part.zip", make_zip({"a": "b"})[:-9], "archive"),
    ("part.jar", make_zip({"a": "b"})[:-9], "archive"), ("part.rar", b"no archive", "archive"), ("bundle", b"\x28\xb5\x2f\xfdjunk", "archive"),
    ("tool", PYTHON_PROGRAM, "python-archive"), ("tool.exe", b"MZ" + PYTHON_PROGRAM[4:], "python-archive"), ("package-lock.json", b"{" + b" " * 2000 + b"}", None)])
def test_of_what_was_not_read_it_is_known_what_may_be_in_it(tmp_path, monkeypatch, name, data, holds):
    monkeypatch.setattr("binwitness.archive.MANIFEST_MAX_SIZE", 1000)
    walker, _ = walk(tmp_path, "shop.tar", make_tar({f"shop/{name}": data}))
    where = f"shop.tar!/shop/{name}"
    assert walker.not_read == [where] and walker.not_opened == ({where: holds} if holds else {})


def test_a_link_that_leads_nowhere_stands_for_an_archive_or_a_text(tmp_path):
    (tmp_path / "shop").mkdir()
    try:
        for name in ("lib.jar", "package-lock.json"):
            (tmp_path / "shop" / name).symlink_to(f"../gone/{name}")
    except OSError:
        without_links()
    walker = Walker()
    assert list(walker.walk(tmp_path / "shop")) == []
    assert sorted(walker.not_read) == ["shop/lib.jar", "shop/package-lock.json"] and walker.not_opened == {"shop/lib.jar": "archive"}


def test_a_link_in_an_archive_that_leads_nowhere_stands_for_one_or_a_text_too(tmp_path):
    walker, items = walk(tmp_path, "shop.tar", tar_of(*((name, ("symbolic", f"../gone/{name}")) for name in ("lib.jar", "package-lock.json"))))
    assert items == [] and sorted(walker.not_read) == ["shop.tar!/lib.jar", "shop.tar!/package-lock.json"]
    assert walker.not_opened == {"shop.tar!/lib.jar": "archive"}


@pytest.mark.parametrize("name, holds", [("package-lock.json", {}), ("lib.zip", {"shop.zip!/lib.zip": "archive"})])
def test_a_list_of_packages_that_cannot_be_read_holds_no_library(tmp_path, monkeypatch, name, holds):
    monkeypatch.setattr(archive, "SPOOL_SIZE", 10_000)
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as made:
        made.writestr(name, b" " * 100_000)
    walker, items = walk(tmp_path, "shop.zip", packed.getvalue())
    assert items == [] and "decompression bomb" in walker.warnings[0] and walker.not_read == [f"shop.zip!/{name}"] and walker.not_opened == holds
    walker, items = walk(tmp_path, "shop.zip", encrypted(make_zip({name: b"{}"})))
    assert items == [] and "cannot open" in walker.warnings[0] and walker.not_read == [f"shop.zip!/{name}"] and walker.not_opened == holds


@pytest.mark.parametrize("options, why", [({"resource_max": 60}, "larger than 60 bytes"), ({"no_room": lambda location, size: f"no room for {size}"}, "no room for 61"),
                                          ({}, None)])
@pytest.mark.parametrize("name, behind", [("shop.jar", make_jar()), ("shop.sh", b"")])
def test_a_start_script_that_there_is_no_room_for_is_named(tmp_path, name, behind, options, why):
    script = b"#!/bin/sh\n" + b"#" * 50 + b"\n"
    walker, items = walk(tmp_path, "shop.zip", make_zip({f"bin/{name}": script + behind}), code=True, settings=lambda location: True, **options)
    assert (("resource", f"shop.zip!/bin/{name}") in items) == (why is None)
    assert [(at, why in said) for at, said in walker.skipped_resources] == ([(f"shop.zip!/bin/{name}", True)] if why else [])


def test_what_a_link_in_an_archive_leads_to_is_told_of_if_it_is_a_file(tmp_path):
    told = []
    walk(tmp_path, "shop.tar", tar_of(("app/docs/style.css", b"a"), ("app/new.css", ("symbolic", "docs/style.css")), ("app/help", ("symbolic", "docs")),
                                      ("app/gone.css", ("symbolic", "docs/none.css"))), code=True, told_of=lambda at, of_java: told.append((at, of_java)))
    assert sorted(told) == [("shop.tar", False), ("shop.tar!/app/docs/style.css", False), ("shop.tar!/app/new.css", False)]


@pytest.mark.parametrize("path", ["libs/jvm/main/core-jvm-1.0.jar", "opt/jvm/app.jar", "shared/target/jvm/lib-1.0.jar", "app/jmods-tool/a.jar"])
def test_a_folder_named_jvm_is_not_a_java_installation(tmp_path, path):
    # Kotlin's and sbt's projects for several platforms put what is built for the JVM there.
    walker, items = walk(tmp_path, "app.zip", make_zip({path: make_jar()}))
    assert items == [("jar", f"app.zip!/{path}")]


@pytest.mark.parametrize("name", ["service.jar", "service.sh", "service.bash", "service", "service.exe", "service.run"])
def test_a_jar_behind_a_script_or_a_program_is_opened(tmp_path, name):
    """Spring Boot's fully executable jars begin with a shell script, launch4j's with a Windows program."""
    app = make_zip({"BOOT-INF/lib/lib-1.0.jar": make_jar("org.example", "lib", "1.0"), 
                    "org/springframework/boot/loader/JarLauncher.class": b"\xca\xfe\xba\xbe", "pad": b"x" * 20000})
    head = b"MZ" + b"\0" * 600 if name.endswith(".exe") else b"#!/bin/bash\n# a launcher\n" + b"exec java -jar\n" * 40 + b"exit 0\n"
    walker, items = walk(tmp_path, name, head + app)
    assert items == [("jar", name), ("jar", f"{name}!/BOOT-INF/lib/lib-1.0.jar")] and walker.not_read == []


def test_a_script_is_only_a_script(tmp_path):
    walker, items = walk(tmp_path, "run.sh", b"#!/bin/sh\n" + b"echo hello\n" * 5000)
    assert items == [] and walker.warnings == []
    walker, items = walk(tmp_path, "install.sh", b"#!/bin/sh\nexit 0\n" + b"\x1f\x8b\0\0junk" * 200000)
    assert items == [] and walker.not_read == ["install.sh"] and "self-extracting" in walker.warnings[0]
    # Neither a long script nor a short one with a stray byte packs anything, and a program is none.
    for name, data in (("long.sh", b"#!/bin/sh\n" + b"echo hello\n" * 200000), ("short.sh", b"#!/bin/sh\n" + b"echo hello\0\n" * 5000),
                       ("tool.exe", b"MZ" + b"\0" * 2_000_000)):
        walker, items = walk(tmp_path, name, data)
        assert items == [] and walker.warnings == []


@pytest.mark.parametrize("name", ["system/modules.zip", "embedded.war", "dist.tar.gz", "plugins/a.zip"])
def test_an_archive_packed_in_a_jar_is_opened(tmp_path, name):
    inner = {"lib/lib-1.0.jar": make_jar("org.example", "lib", "1.0")}
    data = gzip.compress(make_tar(inner)) if name.endswith(".gz") else make_zip(inner)
    _, items = walk(tmp_path, "server.jar", make_zip({name: data, "META-INF/package-lock.json": "{}"}))
    assert items == [("jar", "server.jar"), ("jar", f"server.jar!/{name}!/lib/lib-1.0.jar")]


def test_zstd_compressed_archives_are_named_not_silently_dropped(tmp_path):
    bundle = make_zip({"layer.tar": archive.ZSTD_MAGIC + b"\0" * 64, "blob.tar.zst": archive.ZSTD_MAGIC + b"\0" * 64})
    walker, items = walk(tmp_path, "bundle.zip", bundle)
    assert items == []
    assert sorted(walker.warnings) == [
        "bundle.zip!/blob.tar.zst: cannot open (_Unsupported: zstd compression is not supported)",
        "bundle.zip!/layer.tar: cannot open (_Unsupported: zstd compression is not supported)"]


def test_build_caches_are_skipped_and_named(tmp_path):
    project = tmp_path / "web"
    files = {".next/cache/webpack/a.js": "x" * 2048, "node_modules/.cache/b/c.js": "x" * 2048,
             "rust/target/debug/build/out.js": "x" * 2048, "rust/target/CACHEDIR.TAG": "Signature: "
             "8a477f597d28d172789f06886806bc55\n", "other/CACHEDIR.TAG": "not a signature",
             "other/app.js": "x" * 2048, ".next/static/chunk.js": "x" * 2048}
    for name, content in files.items():
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text(content)
    bundle = make_zip({"site/.next/cache/d.js": "x" * 2048, "site/e.js": "x" * 2048})
    (project / "site.zip").write_bytes(bundle)
    walker = Walker()
    items = sorted(i.location for i in walker.walk(project))
    assert items == ["web/.next/static/chunk.js", "web/other/app.js", "web/site.zip!/site/e.js"]
    assert walker.skipped_caches == ["web/.next/cache", "web/node_modules/.cache", "web/rust/target"]


def test_a_virtual_environment_marked_as_a_cache_is_read(tmp_path):
    # uv and newer virtualenv put the tag in every environment they make, to keep it out of backups.
    tag = "Signature: 8a477f597d28d172789f06886806bc55\n"
    metadata = "lib/python3.12/site-packages/idna-3.3.dist-info/METADATA"
    for name, content in {".venv/CACHEDIR.TAG": tag, ".venv/pyvenv.cfg": "uv = 0.9.3\n",
                          f".venv/{metadata}": "Name: idna\nVersion: 3.3\n",
                          "target/CACHEDIR.TAG": tag, f"target/{metadata}": "Name: idna\nVersion: 3.2\n"}.items():
        (tmp_path / "app" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / name).write_text(content)
    walker = Walker()
    assert [i.location for i in walker.walk(tmp_path / "app")] == [f"app/.venv/{metadata}"]
    assert walker.skipped_caches == ["app/target"]


def test_an_excluded_directory_is_not_walked(tmp_path, monkeypatch):
    project = tmp_path / "app"
    (project / "target" / "debug").mkdir(parents=True)
    (project / "kept").mkdir()
    try:
        (project / "target" / "debug" / "dangling").symlink_to(tmp_path / "nowhere")
        (project / "kept" / "dangling").symlink_to(tmp_path / "nowhere")
    except OSError:
        without_links()
    walker = Walker(exclude=("*/target/*",))
    walked = []
    original = archive.os.walk

    def recording(*args, **kwargs):
        for current, dirs, files in original(*args, **kwargs):
            walked.append(current)
            yield current, dirs, files
    monkeypatch.setattr(archive.os, "walk", recording)
    assert list(walker.walk(project)) == []
    assert walked and not any("target" in current for current in walked)
    assert walker.warnings == ["app/kept/dangling: broken symbolic link, skipped"]


def test_manifests_of_other_ecosystems_are_noted_outside_their_installed_packages(tmp_path):
    project = tmp_path / "mixed"
    for name in ("setup.py", "svc/go.mod", "rs/Cargo.toml", "venv/lib/site-packages/x/setup.py",
                 "php/vendor/autoload.php", "php/vendor/a/composer.json", "Gemfile", "edge/deno.json", "lisp/project.clj", "all/MODULE.bazel"):
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text("x")
    walker = Walker()
    # What a Python project asks for is compared with what the inputs have.
    assert [(item.kind, item.location) for item in walker.walk(project)] == [("python-project", "mixed/setup.py")]
    assert walker.not_covered == {"Python": ["mixed/setup.py"], "Go": ["mixed/svc/go.mod"],
                                  "Rust": ["mixed/rs/Cargo.toml"], "Ruby": ["mixed/Gemfile"], "Deno": ["mixed/edge/deno.json"],
                                  "Clojure": ["mixed/lisp/project.clj"], "Bazel": ["mixed/all/MODULE.bazel"]}


@pytest.mark.parametrize("filled, beside", [
    (True, "vendor/modules.txt"), (True, "go.mod"), (True, "vendor/github.com/a/b/b.go"), (True, "vendor/autoload.php"),
    (True, "vendor/composer/installed.json"), (True, "composer.json"), (True, "vendor/bundle/ruby/3.3.0/gems/a-1/a.rb"),
    (True, "Gemfile"), (True, "vendor/a/.cargo-checksum.json"), (True, "Cargo.toml"),
    (False, "readme.txt"), (False, "vendor/api/main.py"), (False, "package.json"), (False, "other/go.mod"), (False, "api/vendor/modules.txt")])
def test_a_folder_called_vendor_is_passed_over_where_a_package_manager_filled_it(tmp_path, filled, beside):
    """Where none did, it can be the service of a marketplace that is about its vendors."""
    held = {"shop/vendor/a/requirements.txt": "x", "shop/vendor/a/poetry.lock": "x", "shop/vendor/a/pom.xml": "x",
            "shop/vendor/a/api/composer.lock": "x", "shop/vendor/b/requirements.txt": "x"}
    if not filled:
        held["shop/vendor/requirements.txt"] = "x"
    files = {f"shop/{beside}": "x"} | held
    root = tmp_path / "tree"
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(data)
    manifest = json.dumps([{"Config": "c.json", "RepoTags": ["shop:1"], "Layers": ["0/layer.tar", "1/layer.tar"]}])
    (tmp_path / "tree.zip").write_bytes(make_zip(files))
    (tmp_path / "tree.tar").write_bytes(make_tar(files))
    (tmp_path / "image.tar").write_bytes(make_tar({
        "manifest.json": manifest, "0/layer.tar": make_tar(held), "1/layer.tar": make_tar({f"shop/{beside}": "x"})}))
    for path in (root, tmp_path / "tree.zip", tmp_path / "tree.tar", tmp_path / "image.tar"):
        walker = Walker()
        found = {item.location.split("shop/", 1)[1] for item in walker.walk(path)}
        found |= {at.split("shop/", 1)[1] for named in walker.not_covered.values() for at in named}
        assert {f"shop/{at}" for at in found - {beside}} == (set() if filled else held.keys()), path.name


def test_a_copied_library_that_is_published_for_php_as_well_is_no_php_project(tmp_path):
    """Select2 and Bootstrap have a composer.json in what is copied from them. A project has it at its own top."""
    for name in ("static/vendor/select2/composer.json", "vendor/composer.json", "vendor/api/composer.lock"):
        (tmp_path / "app" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / name).write_text("{}")
    walker = Walker()
    list(walker.walk(tmp_path / "app"))
    assert {language: sorted(at) for language, at in walker.not_covered.items()} == {"PHP": ["app/vendor/api/composer.lock", "app/vendor/composer.json"]}


def tar_of(*members):
    """(name, content) pairs stored in order, names repeated as given; a content naming a link target as
    ``("hard" | "symbolic", target)`` makes a link."""
    import tarfile
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as packed:
        for name, content in members:
            info = tarfile.TarInfo(name)
            if isinstance(content, tuple):
                info.type = tarfile.LNKTYPE if content[0] == "hard" else tarfile.SYMTYPE
                info.linkname = content[1]
                packed.addfile(info)
            else:
                info.size = len(content)
                packed.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def test_a_name_a_tar_stores_twice_is_read_as_it_unpacks(tmp_path):
    first, last = make_jar("org.example", "lib", "1.0"), make_jar("org.example", "lib", "2.0")
    path = tmp_path / "delivery.tar"
    path.write_bytes(tar_of(("lib/lib.jar", first), ("lib/other.jar", first), ("lib/lib.jar", last)))
    found = [(item.location, item.source) for item in Walker().walk(path) if item.kind == "jar"]
    assert found == [("delivery.tar!/lib/other.jar", first), ("delivery.tar!/lib/lib.jar", last)]


def test_a_name_a_layer_stores_twice_is_read_as_it_unpacks(tmp_path):
    first, last = make_jar("org.example", "lib", "1.0"), make_jar("org.example", "lib", "2.0")
    layer = tar_of(("app/lib.jar", first), ("app/lib.jar", last))
    manifest = json.dumps([{"Config": "c.json", "RepoTags": ["t:1"], "Layers": ["l/layer.tar"]}]).encode()
    path = tmp_path / "image.tar"
    path.write_bytes(tar_of(("l/layer.tar", layer), ("manifest.json", manifest)))
    assert [item.source for item in Walker().walk(path) if item.kind == "jar"] == [last]


@pytest.mark.parametrize("none", [[], None])
def test_an_image_without_a_layer_does_not_keep_those_saved_with_it_from_being_read_as_images(tmp_path, none):
    """FROM scratch with nothing but labels, in one ``docker save`` with the others."""
    library, removed = make_jar("org.example", "lib", "1.0"), make_jar("org.example", "gone", "1.0")
    layers = {"a/layer.tar": tar_of(("app/lib.jar", library), ("app/gone.jar", removed)), "b/layer.tar": tar_of(("app/.wh.gone.jar", b""))}
    entries = [{"Config": "e.json", "RepoTags": ["empty:1"], "Layers": none},
               {"Config": "c.json", "RepoTags": ["app:1"], "Layers": list(layers)}]
    path = tmp_path / "images.tar"

    def read(*listed):
        path.write_bytes(tar_of(*layers.items(), ("c.json", b"{}"), ("e.json", b"{}"), ("manifest.json", json.dumps(listed).encode())))
        walker = Walker()
        found = [item.location for item in walker.walk(path) if item.kind == "jar"]
        return found, walker.warnings, walker.not_read
    assert read(*entries) == read(*entries[::-1]) == (["images.tar!/<app:1>/app/lib.jar"], [], [])
    # Where no image has any, what else is in there is read as it lies, as it is beside another program's manifest.json.
    plain = ["images.tar!/a/layer.tar!/app/lib.jar", "images.tar!/a/layer.tar!/app/gone.jar"]
    assert read(entries[0])[0] == plain
    assert read({"Config": "other.json", "Layers": none}, entries[1])[0] == plain


def test_links_to_what_a_tar_does_not_hold_are_reported_and_the_rest_read(tmp_path):
    library = make_jar("org.example", "lib", "1.0")
    path = tmp_path / "delivery.tar"
    path.write_bytes(tar_of(("lib/gone.jar", ("hard", "lib/missing.jar")), ("lib/lib.jar", library)))
    walker = Walker()
    assert [(i.kind, i.location) for i in walker.walk(path)] == [("jar", "delivery.tar!/lib/lib.jar")]
    assert any("gone.jar" in w and "missing.jar" in w for w in walker.warnings)
    manifest = json.dumps([{"Config": "c.json", "RepoTags": ["t:1"], "Layers": ["l/layer.tar"]}]).encode()
    image = tmp_path / "image.tar"
    image.write_bytes(tar_of(("l/layer.tar", ("symbolic", "nowhere.tar")), ("manifest.json", manifest)))
    walker = Walker()
    assert list(walker.walk(image)) == []
    assert any("nowhere.tar" in w for w in walker.warnings)


def test_a_layer_path_leading_out_of_an_unpacked_image_is_not_followed(tmp_path):
    (tmp_path / "outside.tar").write_bytes(make_tar({"z/secret-9.9.jar": make_jar("org.example", "secret", "9.9")}))
    image = tmp_path / "image"
    image.mkdir()
    (image / "manifest.json").write_text(json.dumps([{"Config": "c.json", "RepoTags": ["t:1"],
                                                      "Layers": ["../outside.tar"]}]))
    assert list(Walker().walk(image)) == []


unreadable = pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
                                reason="needs a file system that refuses its owner")


@unreadable
def test_a_directory_that_cannot_be_read_is_said_not_passed_over(tmp_path):
    closed = tmp_path / "delivery" / "closed"
    closed.mkdir(parents=True)
    (closed / "lib-1.0.jar").write_bytes(make_jar("org.example", "lib", "1.0"))
    (tmp_path / "delivery" / "open-1.0.jar").write_bytes(make_jar("org.example", "open", "1.0"))
    closed.chmod(0)
    try:
        walker = Walker()
        assert [i.location for i in walker.walk(tmp_path / "delivery")] == ["delivery/open-1.0.jar"]
        assert any(w.startswith("delivery/closed: directory cannot be read") for w in walker.warnings)
    finally:
        closed.chmod(0o755)


@unreadable
def test_a_directory_that_can_be_listed_but_not_entered_is_named_and_the_rest_scanned(tmp_path):
    closed = tmp_path / "delivery" / "closed"
    (closed / "deeper").mkdir(parents=True)
    (tmp_path / "delivery" / "open-1.0.jar").write_bytes(make_jar("org.example", "open", "1.0"))
    (closed / "shut-1.0.jar").write_bytes(make_jar("org.example", "shut", "1.0"))
    closed.chmod(0o400)
    try:
        walker = Walker()
        names = [item.location for item in walker.walk(tmp_path / "delivery")]
    finally:
        closed.chmod(0o755)
    assert names == ["delivery/open-1.0.jar"]
    assert [w for w in walker.warnings if "closed" in w] == [
        "delivery/closed: directory cannot be entered (Permission denied), not scanned"]


@unreadable
def test_a_jar_that_cannot_be_read_is_reported_and_the_rest_scanned(tmp_path):
    from binwitness.net import Net
    from binwitness.scan import Options, scan
    delivery = tmp_path / "delivery"
    delivery.mkdir()
    (delivery / "closed-1.0.jar").write_bytes(make_jar("org.example", "closed", "1.0"))
    (delivery / "open-1.0.jar").write_bytes(make_jar("org.example", "open", "1.0"))
    (delivery / "closed-1.0.jar").chmod(0)
    result = scan([delivery], Net(cache_dir=tmp_path / "cache", offline=True),
                  Options(vulnerabilities=False, upgrades=False, licenses=False), log=lambda m: None)
    assert any("closed-1.0.jar: cannot open" in w for w in result["warnings"])
    assert "open-1.0.jar" in json.dumps(result)


def test_an_external_extractor_is_given_no_terminal_to_wait_on_and_a_limit(tmp_path, monkeypatch):
    import subprocess
    ran = []

    def run(command, **options):
        ran.append((command, options))
        raise subprocess.TimeoutExpired(command, options["timeout"])
    monkeypatch.setattr(archive.subprocess, "run", run)
    monkeypatch.chdir(tmp_path)
    Path("-o.rar").write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\0" * 64)
    walker = Walker(unpacker="unrar")
    assert list(walker.walk(Path("-o.rar"))) == []
    command, options = ran[0]
    assert options["stdin"] == subprocess.DEVNULL and options["timeout"]
    assert "-p-" in command and all(Path(a).is_absolute() for a in command if a.endswith(".rar"))
    assert any("did not finish" in w for w in walker.warnings)


@pytest.mark.parametrize("name", ["manifest.json", "index.json", "blobs/sha256/abc"])
def test_dangling_image_metadata_does_not_hide_other_tar_members(tmp_path, name):
    entries = {"oci-layout": b"{}", "index.json": b'{"manifests":[{"digest":"sha256:abc"}]}',
               "lib.jar": make_jar(), name: ("symbolic", "absent")}
    if name == "manifest.json":
        del entries["oci-layout"]
    walker, items = walk(tmp_path, "app.tar", tar_of(*entries.items()))
    assert items == [("jar", "app.tar!/lib.jar")]
    assert len(walker.warnings) == 1 and name in walker.warnings[0]


def test_tar_metadata_limit_applies_to_the_target_of_a_link(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "IMAGE_METADATA_MAX_SIZE", 8, raising=False)
    data = tar_of(("metadata.txt", b'[{"Layers":["layer.tar"]}]'), ("manifest.json", ("symbolic", "metadata.txt")),
                  ("layer.tar", make_tar({})), ("lib.jar", make_jar()))
    walker, items = walk(tmp_path, "app.tar", data)
    assert items == [("jar", "app.tar!/lib.jar")]
    assert any("manifest.json" in warning for warning in walker.warnings)


@pytest.mark.parametrize("name", ["META-INF/services/org.Api", "META-INF/spring.factories"])
def test_a_bad_resource_probe_counts_as_unreadable(tmp_path, name):
    data = make_zip({name: "org.lib.Provider"}).replace(b"org.lib.Provider", b"org.lib.Brovider")
    walker, items = walk(tmp_path, "app.war", data, code=True)
    assert not items and walker.skipped_resources[0][0] == f"app.war!/{name}"


def test_configuration_extensions_in_a_war(tmp_path):
    wanted = ["WEB-INF/shiro.ini", "WEB-INF/a.tld", "WEB-INF/classes/application.conf", "WEB-INF/x.cfg",
              "META-INF/spring.handlers", "META-INF/spring.schemas", "META-INF/MANIFEST.MF"]
    ignored = ["WEB-INF/a." + extension for extension in ("json", "txt", "list", "dat")]
    _, items = walk(tmp_path, "site.war", make_zip(dict.fromkeys(wanted + ignored, "org.app.Bean")), code=True)
    assert items == [("resource", f"site.war!/{name}") for name in wanted]


@pytest.mark.parametrize("tool, flag", [("7Z.EXE", "-bd"), ("UNRAR.EXE", "-p-")])
def test_windows_unpackers_get_their_own_flags(tmp_path, monkeypatch, tool, flag):
    commands = []

    def run(command, **options):
        commands.append(command)
        return archive.subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(archive.subprocess, "run", run)
    walk(tmp_path, "delivery.7z", b"", unpacker=tool)
    assert commands[0][0] == tool and flag in commands[0]


def test_a_file_replacing_a_layer_directory_hides_its_contents(tmp_path):
    image = make_image([{"app/lib/old.jar": make_jar(), "app/lib2/live.jar": make_jar()}, {"app/lib": "file"}])
    _, items = walk(tmp_path, "app.tar", image)
    assert [name.split(">/")[-1] for _, name in items] == ["app/lib2/live.jar"]


def test_zero_inode_directories_are_distinguished_by_real_path(tmp_path, monkeypatch):
    import os
    for folder in ("one", "two"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "lib.jar").write_bytes(make_jar())
    original = Path.stat

    def without_inode(path, **options):
        status = original(path, **options)
        return os.stat_result((status.st_mode, 0, *status[2:]))

    monkeypatch.setattr(Path, "stat", without_inode)
    assert [item.location for item in Walker().walk(tmp_path, "app")] == ["app/one/lib.jar", "app/two/lib.jar"]


PACKINGS = {"gzip": gzip.compress, "bzip2": bz2.compress, "xz": lzma.compress}


def noise(seed, size):
    """What no compression makes smaller, so that a cut in what it was packed to is as far back in it."""
    return random.Random(seed).randbytes(size)


def layer_of_programs(count=12):
    """As a layer of an image begins: programs, which are looked at and then read, before the application's jars."""
    return {**{f"usr/bin/p{n:02}": b"\x7fELF" + noise(n, 40_000) for n in range(count)}, "app/a-1.jar": make_jar(),
            "app/b-1.jar": make_jar() + noise(99, 30_000)}


def oci_with(blob):
    files = oci_layout([{}])
    old = next(name for name, data in files.items() if data[:2] == b"\x1f\x8b")
    return {**files, old: blob}


@pytest.mark.parametrize("packing", PACKINGS)
@pytest.mark.parametrize("cut", [1, 4, 8])
def test_a_layer_that_lacks_only_its_last_bytes_is_read(tmp_path, packing, cut):
    whole = PACKINGS[packing](make_tar(layer_of_programs()))
    walker, items = walk(tmp_path, "image.tar", make_tar(oci_with(whole[:-cut])))
    assert [location.rsplit("/", 1)[1] for _, location in items] == ["a-1.jar", "b-1.jar"]
    assert walker.warnings == []


@pytest.mark.parametrize("packing", PACKINGS)
def test_a_layer_cut_short_in_a_file_is_told_of(tmp_path, packing):
    whole = PACKINGS[packing](make_tar(layer_of_programs()))
    walker, items = walk(tmp_path, "image.tar", make_tar(oci_with(whole[:-20_000])))
    assert items == [] and len(walker.not_read) == 1 and "a layer cannot be read" in walker.warnings[0]


@pytest.mark.parametrize("packing", PACKINGS)
def test_a_layer_is_unpacked_once_to_be_read(tmp_path, monkeypatch, packing):
    layer = make_tar(layer_of_programs(60))
    unpacked = count_unpacked(monkeypatch)
    walker, items = walk(tmp_path, "image.tar", make_tar(oci_with(PACKINGS[packing](layer))))
    assert len(items) == 2 and walker.warnings == []
    assert len(layer) * 0.9 < sum(unpacked) < len(layer) * 1.1


def test_a_compressed_tar_is_unpacked_once(tmp_path, monkeypatch):
    content = make_tar(layer_of_programs(60))
    unpacked = count_unpacked(monkeypatch)
    walker, items = walk(tmp_path, "app.tar.gz", gzip.compress(content))
    assert len(items) == 2 and walker.warnings == []
    assert len(content) * 0.9 < sum(unpacked) < len(content) * 1.1


@pytest.mark.parametrize("room", [0, 100_000])
def test_a_layer_is_read_where_there_is_no_room_to_keep_it(tmp_path, monkeypatch, room):
    monkeypatch.setattr(archive, "_room", lambda: room)
    walker, items = walk(tmp_path, "image.tar", make_tar(oci_with(gzip.compress(make_tar(layer_of_programs())))))
    assert [location.rsplit("/", 1)[1] for _, location in items] == ["a-1.jar", "b-1.jar"] and walker.warnings == []


def test_a_layer_is_read_where_what_it_unpacks_to_cannot_be_written(tmp_path, monkeypatch):
    class Full(io.BytesIO):
        def write(self, data):
            if self.tell() + len(data) > 150_000:
                super().write(data[:100])
                raise OSError(28, "No space left on device")
            return super().write(data)
    monkeypatch.setattr(archive.tempfile, "SpooledTemporaryFile", lambda *args, **options: Full())
    walker, items = walk(tmp_path, "image.tar", make_tar(oci_with(gzip.compress(make_tar(layer_of_programs())))))
    assert [location.rsplit("/", 1)[1] for _, location in items] == ["a-1.jar", "b-1.jar"] and walker.warnings == []


def count_unpacked(monkeypatch):
    """How much is read from now on of what is compressed: all of it again each time a decompressor begins anew."""
    counted = []

    class Counting(io.BufferedReader):
        def read(self, size=-1):
            data = super().read(size)
            counted.append(len(data))
            return data
    monkeypatch.setattr(archive, "_DECOMPRESSORS", {
        begins: lambda file, opened=opened: opened(Counting(file)) for begins, opened in archive._DECOMPRESSORS.items()})
    return counted
