"""What could not be opened or read: it is counted, named, and a gate does not pass over it. Offline throughout."""
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import posixpath
import re
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from binwitness import cli, npm, pypi
from binwitness.archive import LOCKFILES, ZSTD_MAGIC, Walker
from binwitness.comparison import compare_results
from binwitness.localdb import LocalDb
from binwitness.net import Net
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, as_bnd_copies, encrypted, make_jar, make_tar, make_zip, without_links
from test_archive import tar_of
from test_cli import offline
from test_localdb import fetcher, osv_zip

LODASH = {"id": "GHSA-lodash", "modified": "2026-01-01T00:00:00Z", "database_specific": {"severity": "HIGH"},
          "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "versions": ["4.17.20"]}]}
DJANGO = {"id": "PYSEC-django", "modified": "2026-01-01T00:00:00Z", "database_specific": {"severity": "HIGH"},
          "affected": [{"package": {"ecosystem": "PyPI", "name": "django"}, "versions": ["3.2.0"]}]}


def lock(name="lodash", version="4.17.20", **more) -> bytes:
    return json.dumps({"lockfileVersion": 3, "packages": {"": {}, f"node_modules/{name}": {"version": version}}, **more}).encode()


def gated(tmp_path, files: dict, *extra) -> tuple[int, dict]:
    """The exit status of a gate over ``files`` beside a project that has nothing wrong with it, and the result."""
    app = tmp_path / "app"
    for name, data in {"clean/package-lock.json": lock("picocolors", "1.1.1"), **files}.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_bytes(data.encode() if isinstance(data, str) else data)
    if not (tmp_path / "db").exists():
        LocalDb(tmp_path / "db").sync(["osv-npm", "osv-pypi"], fetcher=fetcher(ScriptedTransport({
            "/npm/all.zip": osv_zip(LODASH), "/PyPI/all.zip": osv_zip(DJANGO)})), log=lambda m: None)
    status = cli.main(offline(tmp_path, app, "-o", str(tmp_path / "out"), "--fail-on", "high", "--no-licenses", *extra))
    return status, json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))


def incomplete(result: dict) -> dict:
    return result["summary"]["incomplete"]


def nested(levels: int) -> bytes:
    data = make_zip({"package-lock.json": lock()})
    for level in range(levels):
        data = make_zip({f"{level}.zip": data})
    return data


BUNDLE = make_zip({"package-lock.json": lock()})


@pytest.mark.parametrize("name, data", [
    ("a.zip", encrypted(BUNDLE)), ("a.zip", BUNDLE[:-30]), ("a.war", BUNDLE[:-30]), ("a.zip", nested(10)),
    ("a.tar.zst", ZSTD_MAGIC + b"junk"), ("a.rar", b"neither a rar nor a zip"), ("lib-1.0.jar", b"not a zip")])
def test_a_gate_does_not_pass_over_an_archive_that_was_not_opened(tmp_path, capsys, name, data):
    status, result = gated(tmp_path, {name: data})
    assert status == 4 and incomplete(result) == {"files_not_read": 1}
    shown = capsys.readouterr()
    assert "INCOMPLETE   1 file(s) not read" in shown.out and "could not check everything" in shown.err
    assert any(f"app/{name}" in w for w in result["warnings"]) or result["unidentified"]


def test_what_was_left_out_on_purpose_is_not_a_file_that_was_not_read(tmp_path):
    status, result = gated(tmp_path, {"broken.zip": BUNDLE[:-30]}, "--exclude", "*/broken.zip")
    assert status == 0 and incomplete(result) == {}


def test_an_extractor_that_is_missing_or_fails_leaves_a_file_not_read(tmp_path, monkeypatch):
    path = tmp_path / "a.7z"
    path.write_bytes(b"7z\xbc\xaf\x27\x1cjunk")
    monkeypatch.setattr("binwitness.archive.shutil.which", lambda tool: None)
    walker = Walker()
    assert list(walker.walk(path)) == [] and walker.not_read == ["a.7z"]


def test_an_entry_of_a_jar_that_cannot_be_read_makes_the_jar_one(tmp_path):
    data = bytearray(make_jar("org.example", "lib", "1.0", {"a/B.class": b"\xca\xfe\xba\xbe" + b"x" * 40}))
    data[data.index(b"\xca\xfe\xba\xbe") + 8] ^= 0xff
    _, result = gated(tmp_path, {"lib-1.0.jar": bytes(data)})
    assert incomplete(result).get("files_not_read", 0) == (1 if any("unreadable entries" in w for w in result["warnings"]) else 0)

def spring_boot(front: bytes = b"") -> tuple[bytes, int]:
    """An application with its libraries stored in it, as Spring Boot's plugins pack them, and where the second begins."""
    first = make_jar("org.example", "first", "1.0", {"a/First.class": b"\xca\xfe\xba\xbe"})
    second = make_jar("org.example", "second", "2.0", {"b/Second.class": b"\xca\xfe\xba\xbe"})
    data = front + make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "BOOT-INF/lib/first-1.0.jar": first,
                             "BOOT-INF/lib/second-2.0.jar": second})
    return data, data.index(second)


SCRIPT = b"#!/bin/bash\n" + b"exec java -jar\n" * 1200 + b"exit 0\n"
PROGRAM = b"MZ" + b"\0" * 20_000


@pytest.mark.parametrize("name, front", [("app.jar", b""), ("app.war", b""), ("app.zip", b""), ("app", b""), ("app.jar", SCRIPT),
                                         ("app", SCRIPT), ("app.exe", PROGRAM)])
def test_an_archive_that_is_cut_short_is_not_taken_for_one_that_is_stored_in_it(tmp_path, name, front):
    """The directory of a zip is at its end. Without it zipfile finds that of the last library before the cut."""
    data, second = spring_boot(front)
    status, result = gated(tmp_path, {name: data[:second]})
    assert status == 4 and incomplete(result)["files_not_read"] == 1 and any("cut short" in w for w in result["warnings"])
    assert [c["name"] for c in result["components"]] == ["picocolors"]


@pytest.mark.parametrize("name, front", [("app.jar", b""), ("app.jar", SCRIPT), ("app.exe", PROGRAM)])
def test_an_archive_that_is_whole_is_read_whatever_is_before_it(tmp_path, name, front):
    _, result = gated(tmp_path, {name: spring_boot(front)[0]})
    assert "files_not_read" not in incomplete(result)
    assert {"first", "second"} <= {c["name"].rpartition(":")[2] for c in result["components"]}

@pytest.mark.parametrize("name, front", [("app.jar", b""), ("app.war", b""), ("app", SCRIPT), ("app.exe", PROGRAM)])
def test_a_jar_whose_extra_fields_do_not_parse_is_read(tmp_path, name, front):
    whole = as_bnd_copies(spring_boot()[0])
    with pytest.raises(zipfile.BadZipFile):
        zipfile.ZipFile(io.BytesIO(whole))
    status, result = gated(tmp_path, {name: front + whole, "lib/bundles.zip": make_zip({"b/third.jar": as_bnd_copies(
        make_jar("org.example", "third", "3.0", {"c/Third.class": b"\xca\xfe\xba\xbe"}))})})
    assert incomplete(result).get("files_not_read", 0) == 0 and not any("cannot open" in w for w in result["warnings"])
    assert {"first", "second", "third"} <= {c["name"].rpartition(":")[2] for c in result["components"]}


@pytest.mark.parametrize("cut", [0.5, 0.9])
def test_a_jar_whose_extra_fields_do_not_parse_and_that_is_cut_short_is_told(tmp_path, cut):
    whole = as_bnd_copies(spring_boot()[0])
    status, result = gated(tmp_path, {"app.jar": whole[:int(len(whole) * cut)]})
    assert status == 4 and incomplete(result)["files_not_read"] == 1


def cut_tars() -> dict[str, bytes]:
    """What tarfile reads as the end of a tar where it is none: after one of its two files."""
    whole = make_tar({"a/package-lock.json": lock("picocolors", "1.1.1"), "b/package-lock.json": lock()})
    second = whole.index(b"b/package-lock.json")
    damaged = bytearray(whole)
    damaged[second + 150] ^= 0xff
    return {"between two files": whole[:second], "in a header": whole[:second + 100], "damaged": bytes(damaged)}


@pytest.mark.parametrize("how", cut_tars())
@pytest.mark.parametrize("pack", [bytes, gzip.compress])
def test_a_tar_that_ends_before_its_end_was_not_read_whole(tmp_path, how, pack):
    status, result = gated(tmp_path, {"app.tar": pack(cut_tars()[how])})
    assert status == 4 and incomplete(result) == {"files_not_read": 1}
    assert any("app/app.tar" in w and "cut short or damaged" in w for w in result["warnings"])
    assert {at for c in result["components"] for at in c["locations"]} == {
        "app/clean/package-lock.json", "app/app.tar!/a/package-lock.json"}


@pytest.mark.parametrize("how", cut_tars())
def test_a_layer_that_ends_before_its_end_was_not_read_whole(tmp_path, how):
    image = make_tar({"manifest.json": json.dumps([{"Config": "c.json", "RepoTags": ["a:1"], "Layers": ["l/layer.tar"]}]),
                      "c.json": "{}", "l/layer.tar": cut_tars()[how]})
    status, result = gated(tmp_path, {"image.tar": image})
    assert status == 4 and incomplete(result) == {"files_not_read": 1}
    assert any("a layer" in w and "cut short or damaged" in w for w in result["warnings"])


SEVEN_ZIP = b"7z\xbc\xaf\x27\x1c"
NOT_OPENED = {"app.deb": b"!<arch>\ndebian-binary   ", "app.rpm": b"\xed\xab\xee\xdb\x03\x00", "App.msi": b"\xd0\xcf\x11\xe0",
              "app.cab": b"MSCF", "app.iso": bytes(64), "App.dmg": b"x\xda", "app.apk": make_zip({"classes.dex": b"dex"}),
              "App.ipa": make_zip({"Payload/App.app/Info.plist": b""}), "payload.pkg": b"xar!\x00\x1c",
              "payload.cpio": b"070701", "app.snap": b"hsqs", "renamed.bin": b"!<arch>\ndebian-binary   ",
              "setup-nsis.exe": PROGRAM + b"\0\0\0\0\xef\xbe\xad\xdeNullsoftInst",
              "setup-inno.exe": PROGRAM + b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a",
              "setup-7z.exe": PROGRAM + SEVEN_ZIP + b"\0\4" + zlib.crc32(bytes(20)).to_bytes(4, "little") + bytes(20)}


@pytest.mark.parametrize("name", NOT_OPENED)
def test_a_package_of_the_system_or_an_installer_is_named_as_not_opened(tmp_path, name):
    status, result = gated(tmp_path, {name: NOT_OPENED[name] + bytes(600)})
    assert status == 4 and incomplete(result) == {"files_not_read": 1}
    assert any(w.startswith(f"app/{name}: ") and "not opened" in w for w in result["warnings"])


@pytest.mark.parametrize("name, content", [("Dockerfile.deb", b"FROM debian:12\nRUN apt-get update\n"), ("Dockerfile.rpm", "FROM fedora  # für\n".encode() * 300)])
def test_a_text_file_that_only_ends_like_a_package_of_the_system_is_none(tmp_path, name, content):
    status, result = gated(tmp_path, {name: content})
    assert status == 0 and incomplete(result) == {} and result["not_read"] == []


COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e" + bytes(12) + (312).to_bytes(4, "big")


@pytest.mark.parametrize("name, front, library, behind", [
    ("shop.exe", PROGRAM, b"python312.dll", bytes(52)), ("signed.exe", PROGRAM, b"python312.dll", bytes(200_000)),
    ("shop", b"\x7fELF" + bytes(1 << 20), b"libpython3.12.so.1.0", bytes(4000)), ("shop-mac", b"\xcf\xfa\xed\xfe" + bytes(1 << 20), b"Python", bytes(4000)),
    ("shop-rpath", b"\xcf\xfa\xed\xfe" + bytes(1 << 20), b"@rpath/libpython3.11.dylib", bytes(4000)), ("shop-pypy", b"\x7fELF" + bytes(1 << 20), b"libpypy3.11-c.so", bytes(4000))])
def test_a_program_that_holds_its_python_packages_is_named_as_not_opened(tmp_path, name, front, library, behind):
    status, result = gated(tmp_path, {name: front + COOKIE + library + behind})
    assert (status, incomplete(result)) == (4, {"files_not_read": 1})
    assert any(w.startswith(f"app/{name}: ") and "PyInstaller" in w for w in result["warnings"])


def test_what_only_looks_like_one_is_no_package_of_the_system(tmp_path):
    """An uninstaller has the marks of the installer that left it, and 7za.exe the one it looks for in a file."""
    status, result = gated(tmp_path, {"button.test.js.snap": "// Jest Snapshot v1\n", "tool.exe": PROGRAM,
                                      "uninstall.exe": PROGRAM + b"\1\0\0\0\xef\xbe\xad\xdeNullsoftInst",
                                      "unins000.exe": PROGRAM + b"Inno Setup Setup Data (6.3.0)",
                                      "7za.exe": PROGRAM + SEVEN_ZIP + bytes(40),
                                      "looks-for-one.exe": PROGRAM + COOKIE[:8] + bytes(600),
                                      "libz.a": b"!<arch>\n" + bytes(600), "native.lib": b"!<arch>\n" + bytes(600),
                                      "archive.bin": b"!<arch>\nlibz.o/         "})
    assert status == 0 and not incomplete(result)


# ---- container images ----

@pytest.mark.parametrize("name, pack", [
    ("a.tbz", bz2.compress), ("a.tb2", bz2.compress), ("backup.bin", bz2.compress), ("backup", bz2.compress),
    ("a.tar.lzma", lambda data: lzma.compress(data, lzma.FORMAT_ALONE)), ("a.tlz", lambda data: lzma.compress(data, lzma.FORMAT_ALONE))])
def test_a_tar_is_read_whatever_it_is_compressed_with_and_called(tmp_path, name, pack):
    status, result = gated(tmp_path, {name: pack(make_tar({"package-lock.json": lock()}))})
    assert status == 3 and "files_not_read" not in incomplete(result)


@pytest.mark.parametrize("name, data", [
    ("a.tar.lz4", b"\x04\x22\x4d\x18junk"), ("a.tar.Z", b"\x1f\x9d\x90junk"), ("backup", b"\x1f\x9d\x90junk"), ("a.tar.lz", b"LZIP\x01junk"),
    ("a.jar.gz", gzip.compress(BUNDLE)), ("a.war.xz", lzma.compress(BUNDLE)), ("a.tar.zst", b"\x28\xb5\x2f\xfdjunk"), ("backup.zst", b"\x28\xb5\x2f\xfdjunk"),
    ("a.tar.gz.gz", gzip.compress(gzip.compress(make_tar({"package-lock.json": lock()})))),
    ("a.tar.zst.gz", gzip.compress(b"\x28\xb5\x2f\xfdjunk")), ("backup.xz", lzma.compress(b"\x04\x22\x4d\x18junk")),
    ("a.gz", gzip.compress(gzip.compress(gzip.compress(b"text")))),     # how deep it goes is not followed: it can be without end
    ("backup.xz", lzma.compress(bz2.compress(make_tar({"package-lock.json": lock()}))))])
def test_what_is_compressed_in_another_way_is_named_as_not_opened(tmp_path, name, data):
    status, result = gated(tmp_path, {name: data})
    assert (status, incomplete(result)) == (4, {"files_not_read": 1})
    assert any(w.startswith(f"app/{name}: ") for w in result["warnings"])


def test_a_compressed_file_that_is_no_archive_is_nothing_missing(tmp_path):
    files = {"dump.bz2": bz2.compress(b"text " * 4000), "short.bz2": bz2.compress(b"text")[:-6], "notes.gz": gzip.compress(b"text"), "z": b"\x1f\x9d",
             "access.log.zst": b"\x28\xb5\x2f\xfdjunk", "orders.csv.lz4": b"\x04\x22\x4d\x18junk", "app.js.map.zst": b"\x28\xb5\x2f\xfdjunk",
             "twice.gz": gzip.compress(gzip.compress(b"text"))}
    status, result = gated(tmp_path, files)
    assert (status, incomplete(result), result["warnings"]) == (0, {}, [])


def test_the_package_lists_of_apt_are_nothing_missing(tmp_path):
    """Ubuntu's images keep them compressed with lz4, and few Dockerfiles remove them."""
    at = "var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_bionic_main_binary-amd64_Packages.lz4"
    held = {at: b"\x04\x22\x4d\x18junk", "srv/app/package-lock.json": lock()}
    for name, files in (("folder", held), ("rootfs", {"rootfs.tar": make_tar(held)}), ("other", {at.replace("apt", "app"): held[at]})):
        (tmp_path / name).mkdir()
        _, result = gated(tmp_path / name, files)
        assert incomplete(result).get("files_not_read", 0) == (name == "other"), name


def asar(files: dict, unpacked=(), cut: int = 0) -> bytes:
    """As @electron/asar writes it: the length of the header, the header, and the files one after the other."""
    tree, data = {"files": {}}, b""
    for name, content in files.items():
        *folders, last = name.split("/")
        at = tree
        for folder in folders:
            at = at["files"].setdefault(folder, {"files": {}})
        if isinstance(content, dict):
            at["files"][last] = content
        elif name in unpacked:
            at["files"][last] = {"size": len(content), "unpacked": True}
        else:
            at["files"][last] = {"size": len(content), "offset": str(len(data))}
            data += content
    header = json.dumps(tree).encode()
    padded = header + b"\0" * (-len(header) % 4)
    packed = struct.pack("<4I", 4, len(padded) + 8, len(padded) + 4, len(header)) + padded + data
    return packed[:len(packed) - cut]


INSTALLED = json.dumps({"name": "lodash", "version": "4.17.20"}).encode()


def test_an_electron_application_is_read(tmp_path):
    files = {"package.json": b'{"name": "desk", "dependencies": {"lodash": "^4"}}', "main.js": b"x",
             "node_modules/lodash/package.json": INSTALLED, "lib/link.js": {"link": "main.js"},
             "plugins/one.zip": make_zip({"package-lock.json": lock("picocolors", "1.0.0")})}
    status, result = gated(tmp_path, {"resources/app.asar": asar(files)})
    assert (status, result["not_covered"]) == (3, {}) and "files_not_read" not in incomplete(result)
    at = {item["purl"]: item["locations"] for item in result["components"]}
    assert at["pkg:npm/lodash@4.17.20"] == ["app/resources/app.asar!/node_modules/lodash/package.json"]
    assert at["pkg:npm/picocolors@1.0.0"] == ["app/resources/app.asar!/plugins/one.zip!/package-lock.json"]
    # Under any name, and what is kept beside the archive is read there.
    beside = {"core": asar({"node_modules/lodash/package.json": INSTALLED}, unpacked=["node_modules/lodash/package.json"]),
              "core.unpacked/node_modules/lodash/package.json": INSTALLED}
    assert gated(tmp_path / "beside", beside)[0] == 3


def test_an_archive_of_node_modules_is_what_the_folder_would_be(tmp_path):
    """As VS Code, and what is made from it, has them: resources/app/node_modules.asar, with the packages at the top of it."""
    app = {"resources/app/package.json": b'{"name": "Code", "dependencies": {"lodash": "^4", "@s/one": "^1", "keytar": "^7"}}',
           "resources/app/node_modules.asar.unpacked/keytar/build/Release/keytar.node": b"\x7fELF"}
    packages = {"lodash/package.json": INSTALLED, "@s/one/package.json": b'{"name": "@s/one", "version": "1.2.0", "dependencies": {"ms": "^2"}}',
                "@s/one/node_modules/ms/package.json": b'{"name": "ms", "version": "2.0.0"}', "@s/one/esm/package.json": b'{"type": "module"}',
                "lodash/package-lock.json": lock("tap", "1.0.0"), "lodash/lodash.js": b"x" * 2000,
                "keytar/package.json": b'{"name": "keytar", "version": "7.9.0"}', "keytar/build/Release/keytar.node": b"\x7fELF"}
    unpacked = ["keytar/build/Release/keytar.node"]
    status, result = gated(tmp_path, app | {"resources/app/node_modules.asar": asar(packages, unpacked)})
    assert {item["purl"]: item["locations"] for item in result["components"] if item["name"] != "picocolors"} == {
        f"pkg:npm/{purl}": [f"app/resources/app/node_modules.asar!/{at}/package.json"] for purl, at in (
            ("lodash@4.17.20", "lodash"), ("%40s/one@1.2.0", "@s/one"), ("ms@2.0.0", "@s/one/node_modules/ms"), ("keytar@7.9.0", "keytar"))}
    assert (result["not_covered"], result["missing_dependencies"], result["unmatched_scripts"]) == ({}, {}, [])
    del packages["lodash/package.json"], packages["lodash/lodash.js"]
    _, result = gated(tmp_path / "without", app | {"resources/app/node_modules.asar": asar(packages, unpacked)})
    assert result["missing_dependencies"] == {"npm": {"app/resources/app/package.json": {"lodash": "^4"}}}


def test_what_an_electron_archive_keeps_beside_it_is_there_for_the_application(tmp_path):
    names = [f"node_modules/{name}/package.json" for name in ("lodash", "sharp")]
    files = {"package.json": b'{"name": "desk", "dependencies": {"lodash": "^4", "sharp": "^0.32"}}', names[0]: INSTALLED,
             names[1]: b'{"name": "sharp", "version": "0.32.6"}'}
    beside = {f"resources/app.asar.unpacked/{names[1]}": files[names[1]]}
    _, result = gated(tmp_path, {"resources/app.asar": asar(files, unpacked=[names[1]]), **beside})
    assert (result["missing_dependencies"], result["not_covered"]) == ({}, {})
    _, result = gated(tmp_path / "without", {"resources/app.asar": asar(files, unpacked=[names[1]])})
    assert result["missing_dependencies"] == {"npm": {"app/resources/app.asar!/package.json": {"sharp": "^0.32"}}}


@pytest.mark.parametrize("data", [
    asar({"main.js": b"x" * 99, "node_modules/lodash/package.json": INSTALLED}, cut=20), asar({"a": {"size": -5, "offset": "0"}}),
    asar({"a": {"size": 1, "offset": "x"}}), asar({"a": {"size": "1", "offset": "0"}}), asar({"a": b"x"})[:60],
    struct.pack("<4I", 4, 20, 16, 11) + b'{"files":7}' + b"\0" * 16,
    struct.pack("<4I", 4, 20, 16, 9) + b'{"files":' + b"\0" * 16, struct.pack("<4I", 4, 1 << 31, (1 << 31) - 4, 1 << 31) + b'{"files":'])
def test_an_electron_archive_that_is_damaged_was_not_read(tmp_path, data):
    status, result = gated(tmp_path, {"app.asar": data})
    assert (status, incomplete(result)) == (4, {"files_not_read": 1}), result["warnings"]


def zip_of_links(files: dict, links: dict) -> bytes:
    """As ``zip --symlinks`` stores them: what a link leads to is its content."""
    import io
    with zipfile.ZipFile(buffer := io.BytesIO(), "w") as packed:
        for name, content in files.items():
            packed.writestr(name, content)
        for name, target in links.items():
            info = zipfile.ZipInfo(name)
            info.create_system, info.external_attr = 3, 0o120777 << 16
            packed.writestr(info, target)
    return buffer.getvalue()


def tar_of_links(files: dict, links: dict) -> bytes:
    return tar_of(*files.items(), *((name, ("symbolic", target)) for name, target in links.items()))


@pytest.mark.parametrize("name, pack", [("a.tar", tar_of_links), ("a.zip", zip_of_links)])
@pytest.mark.parametrize("at, target", [
    ("app/lib/a-1.0.jar", "/usr/share/java/a-1.0.jar"), ("app/lib/a-1.0.jar", "../../../shared/a-1.0.jar"), ("app/package-lock.json", "gone"),
    ("app/node_modules", "/srv/node_modules"), ("app/node_modules/@a/b", "../../../b"), ("app/packages", "/srv/node_modules"), ("app/WEB-INF/lib", "/usr/share/java"), ("app/lib/a.jar", "a.jar"), ("app/lib/a.jar", "b/a.jar"),
    # A JDK's own jars are no components, by their names and in a JDK.
    ("app/lib/tools.jar", "/usr/share/java/tools.jar"), ("usr/lib/jvm/java-17-openjdk-amd64/lib/ext/a.jar", "/usr/share/java/a.jar"),
    # From where the link is, and from nowhere else.
    ("app/lib/a.jar", "readme.txt/../a/b.jar"), ("app/lib/a.jar", "there/b.jar"), ("app/node_modules/b", "../../../b")])
def test_a_link_out_of_an_archive_to_what_would_be_read_was_not_read(tmp_path, name, pack, at, target):
    status, result = gated(tmp_path, {name: pack({"app/readme.txt": b"x", "app/there/b.jar": make_jar("org.example", "a", "1.0")}, {at: target, "app/lib/b": "b"})})
    assert (status, incomplete(result)["files_not_read"]) == (4, 1)
    assert any(w.startswith(f"app/{name}!/{at}: ") for w in result["warnings"])


@pytest.mark.parametrize("name, pack", [("a.tar", tar_of_links), ("a.zip", zip_of_links)])
def test_a_link_within_an_archive_leads_to_what_is_read_there(tmp_path, name, pack):
    jar = make_jar("org.example", "a", "1.0")
    links = {"app/lib/a.jar": "a-1.0.jar", "app/current": "releases/7", "app/lib/b.jar": "../current/lib/b-1.0.jar",
             "usr/share/a.jar": "/app/lib/a-1.0.jar", "app/node_modules": "./releases", "x/lib": "../../app/./lib/../lib"[3:], "app/libz.so": "/usr/lib/libz.so.1"}
    _, result = gated(tmp_path, {name: pack({"app/lib/a-1.0.jar": jar, "app/releases/7/lib/b-1.0.jar": jar}, links)})
    assert "files_not_read" not in incomplete(result), result["warnings"]
    assert not any("link" in w for w in result["warnings"])
    # Of others that lead nowhere there may be many: they are told of together, and nothing that is read is missing.
    status, result = gated(tmp_path, {name: pack({"a": b"x"}, {f"etc/{n}": f"/proc/{n}" for n in "abcde"})})
    assert (status, incomplete(result)) == (0, {})
    assert [w for w in result["warnings"] if "link" in w] == [
        f"app/{name}: 5 symbolic links lead to what it does not hold (etc/a, etc/b, etc/c and 2 more)"]
    assert gated(tmp_path, {name: pack({"a": b"x"}, {"app/lib/a.jar": "/x/a.jar"})}, "--exclude", "*.jar")[0] == 0
    # Sources that link to a package where it will be installed.
    sources = {"web/package-lock.json": lock("picocolors", "1.1.1"), "web/package.json": b'{"dependencies": {"picocolors": "1"}}'}
    status, result = gated(tmp_path, {name: pack(sources, {"web/client/picocolors": "../node_modules/picocolors"})})
    assert (status, incomplete(result)) == (0, {})


@pytest.mark.parametrize("name, pack", [("a.tar", tar_of_links), ("a.zip", zip_of_links)])
def test_what_a_link_makes_a_lock_file_is_read_as_one(tmp_path, name, pack):
    """In a folder it would be: the name of what it leads to says nothing."""
    files = {"app/deps/production.json": lock(), "app/package.json": b'{"dependencies": {"lodash": "^4"}}'}
    status, result = gated(tmp_path, {name: pack(files, {"app/package-lock.json": "deps/production.json"})})
    assert (status, result["not_covered"]) == (3, {})
    assert [item["locations"] for item in result["components"] if item["purl"] == "pkg:npm/lodash@4.17.20"] == [[f"app/{name}!/app/package-lock.json"]]


def test_what_could_not_be_read_is_listed_and_a_copy_in_it_is_not_taken_for_upgraded(tmp_path):
    """A new project has the package at a newer version, and nothing else shows that the first one is still there."""
    gated(tmp_path, {})
    place, newer = "node_modules/lodash/package.json", INSTALLED.replace(b"4.17.20", b"4.17.21")

    def scanned(name, files):
        (tmp_path / name).mkdir()
        (tmp_path / name / "shop.zip").write_bytes(make_zip(files))
        cli.main(offline(tmp_path, tmp_path / name / "shop.zip", "-o", str(tmp_path / name / "out"), "--no-licenses"))
        return json.loads((tmp_path / name / "out" / "binwitness.json").read_text("utf-8"))
    old, new = scanned("old", {place: INSTALLED}), scanned("new", {place: INSTALLED[:-4], f"web/{place}": newer, "web/yarn.lock": b"<<<<<<< HEAD\n"})
    assert [(f["package"], f["status"], f["reason"]) for f in compare_results(old, new)["findings"]] == [
        ("lodash", "unconfirmed", "files-not-looked-up")]
    assert (old["not_read"], new["not_read"]) == ([], [f"shop.zip!/{place}", "shop.zip!/web/yarn.lock"])


def image_of_links(files: dict, links: dict) -> bytes:
    manifest = json.dumps([{"Config": "c.json", "RepoTags": ["shop:1"], "Layers": ["0/layer.tar", "1/layer.tar"]}]).encode()
    return make_tar({"manifest.json": manifest, "0/layer.tar": tar_of_links(files, {}), "1/layer.tar": tar_of_links({}, links)})


def asar_of_links(files: dict, links: dict) -> bytes:
    return asar(files | {name: {"link": posixpath.normpath(posixpath.join(posixpath.dirname(name), target))} for name, target in links.items()})


@pytest.mark.parametrize("name, pack", [("a.tar", tar_of_links), ("a.zip", zip_of_links), ("a.asar", asar_of_links), ("image.tar", image_of_links)])
def test_what_a_link_makes_a_folder_of_packages_is_read_as_one(tmp_path, name, pack):
    files = {"app/deps/lodash/package.json": INSTALLED, "app/deps/lodash/lodash.js": b"x", "app/package.json": b'{"dependencies": {"lodash": "^4"}}'}
    status, result = gated(tmp_path, {name: pack(files, {"app/node_modules": "deps"})})
    assert (status, result["not_covered"]) == (3, {}), result["warnings"]
    assert [item["locations"][0].partition("app/node_modules")[2] for item in result["components"] if item["name"] == "lodash"] == ["/lodash/package.json"]
    # What is one by its own name as well is listed where it is, and not once more for the link.
    files = {"app/node_modules/lodash/package.json": INSTALLED, "app/node_modules/lodash/lodash.js": b"x"}
    _, result = gated(tmp_path, {name: pack(files, {"web/node_modules": "../app/node_modules"})})
    assert [len(item["locations"]) for item in result["components"] if item["name"] == "lodash"] == [1]


@pytest.mark.parametrize("links, read", [
    ({"app/node_modules/lodash": "../../store/lodash"}, "app/node_modules/lodash"),
    ({"app/node_modules/@acme/lodash": "../../../store/lodash"}, "app/node_modules/@acme/lodash"),
    ({"deps/lodash": "../store/lodash", "app/node_modules": "../deps"}, "app/node_modules/lodash"),
    ({"deps/@acme": "../scoped", "scoped/lodash": "/store/lodash", "app/node_modules": "../deps"}, "app/node_modules/@acme/lodash"),
    ({"app/node_modules/.pnpm": "../../store"}, None), ({"app/lodash": "../store/lodash"}, None),
    # A folder of the project itself, as the packages of a repository are linked to.
    ({"site/node_modules/lodash": "../packages/lodash"}, None), ({"site/web/node_modules/lodash": "../../packages/lodash"}, None),
    ({"site/web/node_modules": "../../deps", "deps/lodash": "../site/packages/lodash"}, None),
    # A project that npm link made a command of.
    ({"usr/lib/node_modules/lodash": "../../../tool"}, None), ({"usr/lib/node_modules/lodash": "/other"}, None)])
@pytest.mark.parametrize("name, pack", [("a.tar", tar_of_links), ("a.zip", zip_of_links), ("image.tar", image_of_links)])
def test_a_package_that_a_link_puts_among_the_installed_is_one(tmp_path, name, pack, links, read):
    files = {"store/lodash/package.json": INSTALLED, "store/lodash/lodash.js": b"x", "site/package.json": b'{"workspaces": ["packages/*"]}',
             "site/packages/lodash/package.json": INSTALLED,
             "tool/package.json": INSTALLED, "tool/node_modules/b/index.js": b"x", "other/package.json": INSTALLED, "other/yarn.lock": b""}
    _, result = gated(tmp_path, {name: pack(files, links)})
    assert [at.partition("!/")[2].rpartition(">/")[2] for item in result["components"] for at in item["locations"] if item["name"] == "lodash"] == (
        [f"{read}/package.json"] if read else [])
    assert "files_not_read" not in incomplete(result), result["warnings"]


def folder_of_links(files: dict, links: dict, top) -> None:
    for name, data in files.items():
        (top / name).parent.mkdir(parents=True, exist_ok=True)
        (top / name).write_bytes(data)
    for name, target in links.items():
        (top / name).parent.mkdir(parents=True, exist_ok=True)
        try:        # Windows follows its own slashes only, and opens no file by a link that was made as one to a folder
            (top / name).symlink_to(target.replace("/", os.sep), target_is_directory=not ((top / name).parent / target).is_file())
        except OSError:
            without_links()


def installed_in(tmp_path, name, pack, files, links, *extra):
    """Where in a tar, a zip, an image or a folder of files and links each npm package is found, and the result."""
    if pack is folder_of_links:
        folder_of_links(files, links, tmp_path / "app" / name)
    _, result = gated(tmp_path, {name: pack(files, links)} if pack is not folder_of_links else {}, *extra)
    return {f"{item['name']}@{item['version']}": sorted(re.split(r"app/(?:folder/|a\.(?:tar|zip)!/|image\.tar!/<shop:1>/)", at)[1] for at in item["locations"])
            for item in result["components"] if item["name"] != "picocolors"}, result


def test_a_package_that_a_folder_has_by_links_out_of_it_is_found(tmp_path):
    """Whoever scans a folder has what its links lead to."""
    folder_of_links({"shared/package.json": b'{"name": "lodash", "version": "4.17.20"}', "app/packages/tool/index.js": b"1"},
                    {"app/packages/tool/package.json": "../../../shared/package.json", "app/node_modules/lodash": "../packages/tool"}, tmp_path)
    _, result = gated(tmp_path, {})
    assert [item["locations"] for item in result["components"] if item["name"] == "lodash"] == [["app/node_modules/lodash/package.json"]]


LINKED = pytest.mark.parametrize("name, pack", [("a.tar", tar_of_links), ("a.zip", zip_of_links), ("image.tar", image_of_links), ("folder", folder_of_links)])


@LINKED
@pytest.mark.parametrize("at", ["lib", "vendor"])       # walked before the link, and after it
@pytest.mark.parametrize("manifest, more, read", [
    # What "lodash": "file:./lib/lodash" makes, npm's and pnpm's alike.
    ({"dependencies": {"lodash": "file:./AT/lodash"}}, {}, True),
    ({"dependencies": {"lodash": "file:./AT/lodash"}}, {"AT/lodash/node_modules/b/index.js": b"x"}, True),
    ({"dependencies": {"lodash": "^4"}}, {}, True),
    ({"dependencies": {"lodash": "^4"}, "workspaces": ["packages/*"]}, {}, True),
    # npm link, of a project somewhere else.
    ({"dependencies": {"lodash": "^4"}}, {"AT/lodash/node_modules/b/index.js": b"x"}, False),
    ({"dependencies": {"lodash": "^4"}}, {"AT/lodash/yarn.lock": b""}, False),
    # A workspace is a part of the repository, whatever it goes by.
    ({"workspaces": ["AT/*"]}, {}, False), ({"workspaces": {"packages": ["./AT/lodash"]}}, {}, False),
    ({}, {"pnpm-workspace.yaml": b"# all of them\npackages:\n  # here\n  - 'AT/*' # and there\n  - '!x'\ncatalog:\n  a: 1\n"}, False),
    ({}, {"pnpm-workspace.yaml": b"packages:\r\n- \"AT/**\"\r\n"}, False), ({}, {"pnpm-workspace.yaml": b"packages: ['x', AT/lodash]\n"}, False),
    ({}, {"pnpm-workspace.yaml": b"packages:\n  - x\ncatalog:\n  - AT/*\n"}, True),
    ({}, {"lerna.json": b'{"packages": ["AT/*"]}'}, False),
    ({}, {"AT/lodash/package.json": INSTALLED[:-1] + b', "private": true}'}, False)])
def test_a_folder_that_is_linked_to_as_a_package_is_one_unless_it_is_the_repositorys_own(tmp_path, name, pack, at, manifest, more, read):
    put = lambda text: text.replace("AT", at)
    files = {f"{at}/lodash/package.json": INSTALLED, f"{at}/lodash/lodash.js": b"x", "package.json": put(json.dumps(manifest)).encode(),
             **{put(path): put(data.decode()).encode() for path, data in more.items()}}
    found, result = installed_in(tmp_path, name, pack, {f"site/{path}": data for path, data in files.items()}, {"site/node_modules/lodash": f"../{at}/lodash"})
    assert found == ({"lodash@4.17.20": ["site/node_modules/lodash/package.json"]} if read else {})
    assert "files_not_read" not in incomplete(result), result["warnings"]


@LINKED
def test_a_package_that_links_to_itself_is_none_that_it_has(tmp_path, name, pack):
    links = {"site/node_modules/lodash": "..", "site/packages/a/node_modules/a": "../../a"}
    files = {"site/package.json": INSTALLED, "site/packages/a/package.json": b'{"name": "a", "version": "1.0.0"}'}
    assert installed_in(tmp_path, name, pack, files, links)[0] == {}


@LINKED
@pytest.mark.parametrize("store", [".store", "node_modules/.store"])
def test_the_packages_in_the_store_of_yarn_are_read_by_the_links_to_them(tmp_path, name, pack, store):
    """nodeLinker: pnpm, with the store where Yarn 4.5 has it and where pnpmStoreFolder puts it."""
    lodash, ms = "lodash-npm-4.17.20-566d9324f7", "ms-npm-2.0.0-9e1101a471"
    files = {"package.json": b'{"dependencies": {"lodash": "4.17.20", "@acme/ms": "2.0.0"}}', f"{store}/{lodash}/package/package.json": INSTALLED,
             # What projects have as well, published with a package.
             f"{store}/{lodash}/package/yarn.lock": b"", f"{store}/{lodash}/package/fp/package.json": b'{"dependencies": {"x": "1"}}',
             f"{store}/{lodash}/package/lodash.js": b"x" * 2000, f"{store}/@acme-{ms}/package/package.json": b'{"name": "@acme/ms", "version": "2.0.0", "private": true}'}
    links = {"node_modules/lodash": posixpath.relpath(f"{store}/{lodash}/package", "node_modules"),
             "node_modules/@acme/ms": posixpath.relpath(f"{store}/@acme-{ms}/package", "node_modules/@acme"),
             f"{store}/{lodash}/node_modules/lodash": "../package", f"{store}/{lodash}/node_modules/@acme/ms": f"../../../@acme-{ms}/package"}
    found, result = installed_in(tmp_path, name, pack, {f"site/{path}": data for path, data in files.items()},
                                 {f"site/{path}": target for path, target in links.items()})
    assert sorted(found) == ["@acme/ms@2.0.0", "lodash@4.17.20"]
    assert (result["not_covered"], result["unmatched_scripts"]) == ({}, []), result["warnings"]
    assert "scripts_not_looked_up" not in incomplete(result) and "files_not_read" not in incomplete(result)


@pytest.mark.parametrize("real", ["deps", "packages"])      # walked before the link, and after it
def test_what_a_link_makes_a_folder_of_packages_in_a_folder_is_read_as_one(tmp_path, real):
    (tmp_path / "app" / real / "lodash").mkdir(parents=True)
    (tmp_path / "app" / real / "lodash/package.json").write_bytes(INSTALLED)
    try:
        (tmp_path / "app/node_modules").symlink_to(real, target_is_directory=True)
    except OSError:
        without_links()
    status, result = gated(tmp_path, {"package.json": b'{"dependencies": {"lodash": "^4"}}'})
    assert (status, result["not_covered"]) == (3, {})
    assert [item["locations"] for item in result["components"] if item["name"] == "lodash"] == [["app/node_modules/lodash/package.json"]]


def test_the_links_of_an_image_are_those_that_its_last_layer_leaves(tmp_path):
    def image(*layers):
        manifest = json.dumps([{"Config": "c.json", "RepoTags": ["shop:1"], "Layers": [f"{n}/layer.tar" for n in range(len(layers))]}]).encode()
        return make_tar({"manifest.json": manifest, **{f"{n}/layer.tar": layer for n, layer in enumerate(layers)}})

    def said(name, *layers):
        status, result = gated(tmp_path / name, {"image.tar": image(*layers)})
        return status, incomplete(result).get("files_not_read", 0), [w for w in result["warnings"] if "link" in w]

    jar = make_jar("org.example", "a", "1.0")
    gone = tar_of_links({"app/a.txt": b"x"}, {"app/lib/a-1.0.jar": "/mnt/a-1.0.jar"})
    assert said("gone", gone) == (4, 1, ["app/image.tar!/<shop:1>/app/lib/a-1.0.jar: a symbolic link to /mnt/a-1.0.jar, which the archive does not hold"])
    # Removed, replaced, or with what it leads to brought by another layer.
    for name, layer in {"removed": make_tar({"app/lib/.wh.a-1.0.jar": ""}), "emptied": make_tar({"app/lib/.wh..wh..opq": ""}),
                        "above": make_tar({"app/.wh.lib": ""}), "replaced": make_tar({"app/lib/a-1.0.jar": jar}),
                        "folder": make_tar({"app/lib/a-1.0.jar": None}), "held": make_tar({"mnt/a-1.0.jar": jar})}.items():
        assert said(name, gone, layer)[1:] == (0, []), name
    # A folder in the place of a file.
    _, result = gated(tmp_path / "turned", {"image.tar": image(make_tar({"app/lib/a-1.0.jar": jar}), make_tar({"app/lib/a-1.0.jar": None}))})
    assert [item["name"] for item in result["components"]] == ["picocolors"]
    # What a system has at run time is not in its image, and the sources of a JDK are a package of their own.
    whole = {"etc/mtab": "/proc/mounts", "var/log/access": "/dev/stdout", "var/run": "/run",
             "usr/lib/jvm/java-17-openjdk-amd64/lib/src.zip": "../../openjdk-17/lib/src.zip"}
    assert said("system", tar_of_links({"a": b"x"}, whole)) == (0, 0, [])
    assert gated(tmp_path / "read", {"image.tar": image(tar_of_links({"app/deps.list": b"requests==2.25.0\n"}, {"app/requirements.txt": "deps.list"}))})[1][
        "components"][-1]["locations"] == ["app/image.tar!/<shop:1>/app/requirements.txt"]


def test_what_a_link_makes_a_lock_file_in_a_folder_is_read_as_one(tmp_path):
    (tmp_path / "app/deps").mkdir(parents=True)
    (tmp_path / "app/deps/production.json").write_bytes(lock())
    try:
        (tmp_path / "app/package-lock.json").symlink_to(Path("deps/production.json"))      # Windows follows its own slashes only
    except OSError:
        without_links()
    status, result = gated(tmp_path, {})
    assert (status, "files_not_read" in incomplete(result)) == (3, False)
    assert [item["locations"] for item in result["components"] if item["purl"] == "pkg:npm/lodash@4.17.20"] == [["app/package-lock.json"]]
    # The same in what a 7z archive unpacked, whose links are not to lead out of it.
    (tmp_path / "app/yarn.lock").symlink_to("deps/gone.lock")
    walker = Walker()
    found = [i.location for i in walker._directory(tmp_path / "app", "a.7z!/", 1, follow_links=False) if i.kind == "lockfile"]
    assert "a.7z!/package-lock.json" in found and "a.7z!/yarn.lock" not in found
    assert walker.warnings == ["a.7z!/yarn.lock: a symbolic link to deps/gone.lock, which the archive does not hold"]


def test_a_tar_of_a_whole_system_or_of_a_folder_of_it_holds_what_its_links_lead_to(tmp_path):
    jar = make_jar("org.example", "a", "1.0")
    for name, at in {"root.tar": "rootfs/usr/share/java/a.jar", "opt.tar": "shop/lib/a.jar"}.items():
        links = {f"{at.split('/')[0]}/x/a.jar": "/usr/share/java/a.jar" if name == "root.tar" else "/opt/shop/lib/a.jar"}
        _, result = gated(tmp_path / name, {name: tar_of_links({at: jar}, links)})
        assert "files_not_read" not in incomplete(result), result["warnings"]


def test_a_broken_link_of_a_folder_to_what_would_be_read_was_not_read(tmp_path):
    (tmp_path / "app/lib").mkdir(parents=True)
    try:
        (tmp_path / "app/lib/a-1.0.jar").symlink_to(tmp_path / "gone.jar")
        (tmp_path / "app/notes").symlink_to(tmp_path / "gone")
    except OSError:
        without_links()
    status, result = gated(tmp_path, {})
    assert (status, incomplete(result)) == (4, {"files_not_read": 1})
    assert sorted(result["warnings"]) == ["app/lib/a-1.0.jar: broken symbolic link, skipped", "app/notes: broken symbolic link, skipped"]


def oci(document: bytes, **extra) -> bytes:
    digest = hashlib.sha256(document).hexdigest()
    index = {"manifests": [{"digest": f"sha256:{digest}"}]}
    return make_tar({"oci-layout": "{}", "index.json": json.dumps(index), f"blobs/sha256/{digest}": document, **extra})


@pytest.mark.parametrize("image, why", [
    (make_tar({"manifest.json": json.dumps([{"Config": "c.json", "RepoTags": ["a:1"], "Layers": ["l/layer.tar"]}])}),
     "names 1 layer that is not there"),
    (make_tar({"manifest.json": "[{", "repositories": "{}"}), "manifest.json cannot be read"),
    (make_tar({"manifest.json": "[{", "repositories": "{}", "index.json": "{}"}), "manifest.json cannot be read"),
    (make_tar({"manifest.json": "[{", "repositories": "{}", "oci-layout": "{}"}), "manifest.json cannot be read"),
    (oci(b"{"), "cannot be read"), (oci(json.dumps({"layers": [{"digest": "sha256:" + "0" * 64}]}).encode()), "lacks 1 of its layers"),
    (make_tar({"oci-layout": "{}", "index.json": json.dumps({"manifests": [{"digest": "sha256:" + "0" * 64}]})}), "is missing")])
def test_an_image_that_is_not_whole_is_not_taken_for_an_empty_one(tmp_path, image, why):
    (tmp_path / "image.tar").write_bytes(image)
    walker = Walker()
    assert list(walker.walk(tmp_path / "image.tar")) == []
    assert walker.not_read == ["image.tar"] and why in " ".join(walker.warnings)
    assert set(walker.not_opened) == {"image.tar"}      # so that no search is complete


def test_of_two_files_of_one_path_the_one_that_an_unpacked_archive_has_comes_first(tmp_path):
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive, pytest.warns(UserWarning, match="Duplicate name"):
        for version in ("1.0", "2.0"):
            archive.writestr("lib/one.jar", make_jar("org.example", "one", version))
    (tmp_path / "app.zip").write_bytes(packed.getvalue())
    first, second = [item.source for item in Walker().walk(tmp_path / "app.zip")]
    assert (first, second) == (make_jar("org.example", "one", "2.0"), make_jar("org.example", "one", "1.0"))


@pytest.mark.parametrize("layers", [None, [], "a", {"a": 1}, [5], ["lib.jar", None]])
def test_a_manifest_that_lists_no_layers_is_no_images_and_what_is_beside_it_is_read(tmp_path, layers):
    (tmp_path / "app.tar").write_bytes(make_tar({"manifest.json": json.dumps([{"Layers": layers}]), "lib.jar": make_jar()}))
    walker = Walker()
    assert [item.location for item in walker.walk(tmp_path / "app.tar")] == ["app.tar!/lib.jar"] and walker.warnings == []


def test_a_platform_an_index_names_and_the_layout_leaves_out_is_nothing_missing(tmp_path):
    layer = make_tar({"app/lib-1.0.jar": make_jar()})
    document = json.dumps({"layers": [{"digest": f"sha256:{hashlib.sha256(layer).hexdigest()}"}]}).encode()
    digest = hashlib.sha256(document).hexdigest()
    (tmp_path / "image.tar").write_bytes(make_tar({
        "oci-layout": "{}", f"blobs/sha256/{digest}": document, f"blobs/sha256/{hashlib.sha256(layer).hexdigest()}": layer,
        "index.json": json.dumps({"manifests": [{"digest": f"sha256:{digest}"}, {"digest": "sha256:" + "0" * 64}]})}))
    walker = Walker()
    assert len(list(walker.walk(tmp_path / "image.tar"))) == 1 and walker.not_read == []


def saved_for(*platforms, absent=(), without_layers=()):
    """What ``docker save`` writes of an image that has several platforms: a manifest.json of the first alone, and an
    index.json of them all. ``absent``: named there, and not in the store that it was saved from."""
    blobs, listed, first = {}, [], None

    def blob(content: bytes) -> str:
        digest = hashlib.sha256(content).hexdigest()
        blobs[f"blobs/sha256/{digest}"] = content
        return digest

    for platform in platforms:
        layer = blob(make_tar({f"app/{platform}-1.0.jar": make_jar("org.example", platform, "1.0")}))
        manifest = blob(json.dumps({"layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                                                "digest": f"sha256:{layer}"}]}).encode())
        if platform in absent:
            del blobs[f"blobs/sha256/{manifest}"]
        if platform in (*absent, *without_layers):
            del blobs[f"blobs/sha256/{layer}"]
        listed.append({"digest": f"sha256:{manifest}", "platform": {"os": "linux", "architecture": platform}})
        first = first or layer
    index = blob(json.dumps({"manifests": listed}).encode())
    return make_tar({
        "oci-layout": "{}", **blobs,
        "index.json": json.dumps({"manifests": [{"digest": f"sha256:{index}", "annotations": {
            "io.containerd.image.name": "docker.io/example/app:1.0"}}]}),
        "manifest.json": json.dumps([{"Config": "c", "RepoTags": ["example/app:1.0"], "Layers": [f"blobs/sha256/{first}"]}])})


def test_every_platform_of_a_saved_image_is_read(tmp_path):
    (tmp_path / "image.tar").write_bytes(saved_for("amd64", "arm64"))
    walker = Walker()
    assert sorted(item.location for item in walker.walk(tmp_path / "image.tar") if item.kind == "jar") == [
        "image.tar!/<docker.io/example/app:1.0 (linux/arm64)>/app/arm64-1.0.jar",
        "image.tar!/<example/app:1.0>/app/amd64-1.0.jar"]
    assert walker.not_read == [] and walker.warnings == []


@pytest.mark.parametrize("left_out", ["absent", "without_layers"])
def test_a_platform_that_was_not_saved_is_no_part_of_an_image_that_was(tmp_path, left_out):
    (tmp_path / "image.tar").write_bytes(saved_for("amd64", "arm64", **{left_out: ["arm64"]}))
    walker = Walker()
    assert [item.location for item in walker.walk(tmp_path / "image.tar") if item.kind == "jar"] == [
        "image.tar!/<example/app:1.0>/app/amd64-1.0.jar"]
    assert walker.not_read == []


def test_the_manifest_of_a_web_application_is_no_images(tmp_path):
    (tmp_path / "site.tar").write_bytes(make_tar({"manifest.json": '{"name": "site"}', "lib-1.0.jar": make_jar()}))
    walker = Walker()
    assert len(list(walker.walk(tmp_path / "site.tar"))) == 1 and walker.not_read == walker.warnings == []


# ---- lock files ----

BERRY = '__metadata:\n  version: 8\n\n"picocolors@npm:^1.0.0":\n  version: 1.1.1\n  resolution: "picocolors@npm:1.1.1"\n\n%s'
CLASSIC = '%s@^1.0.0:\n  version "%s"\n  resolved "https://registry.yarnpkg.com/%s/-/%s-%s.tgz#a"\n\n'
PNPM = """lockfileVersion: '9.0'

packages:

  picocolors@1.1.1:
    resolution: {integrity: sha512-x}

%s
snapshots:

  picocolors@1.1.1: {}
"""


def named(found) -> set:
    return {(p.name, p.version) for p in found.packages}


@pytest.mark.parametrize("name, data", [
    ("package-lock.json", lock()[:-5]), ("package-lock.json", b"<<<<<<< HEAD\n" + lock()), ("package-lock.json", b"[]"),
    ("package-lock.json", b'{"lockfileVersion": 4, "installed": {"lodash": "4.17.20"}}'),
    ("package-lock.json", b'{"lockfileVersion": 3, "packages": []}'), ("package-lock.json", b'{"lockfileVersion": 1, "dependencies": [5]}'),
    ("package-lock.json", b'{"name": "x", "lockfileVersion": 2}'),
    ("pnpm-lock.yaml", (PNPM % "<<<<<<< HEAD\n  lodash@4.17.20: {}\n\n" + "---\n" + PNPM % "").encode()),
    ("yarn.lock", (CLASSIC % ("a", "1.0.0", "a", "a", "1.0.0") + "<<<<<<< HEAD\n" + CLASSIC % ("b", "1.0.0", "b", "b", "1.0.0")
                   + "=======\n>>>>>>> main\n").encode()),
    ("yarn.lock", (BERRY % '"lodash@npm:^4.17.0,\n  lodash@npm:^4.17.20":\n  version: 4.17.20\n').encode()),
    ("yarn.lock", CLASSIC.encode("utf-16-le")),
    ("pnpm-lock.yaml", (PNPM % "<<<<<<< HEAD\n  lodash@4.17.20:\n    resolution: {integrity: sha512-y}\n\n=======\n>>>>>>> main\n").encode()),
    ("pnpm-lock.yaml", b"lockfileVersion: '9.0'\n\npackages:\n\n  {lodash: 4.17.20}\n"),
    ("uv.lock", b'version = 9\n[[distribution]]\nname = "django"\nversion = "3.2.0"\n'),
    ("pylock.toml", b'lock-version = "1.0"\n[[packages]]\nname = "django"\n'), ("pylock.toml", b'lock-version = "1.0"\n[[package]]\nname = "django"\n'),
    ("poetry.lock", b'package = "django"\n'), ("uv.lock", b'version = 1\npackage = ["django"]\n'),
    ("uv.lock", b'version = 1\n[[package]]\nname = "six"\nversion = "1.0"\n[[package]]\nid = "django"\nversion = "3.2.0"\n'),
    ("Pipfile.lock", b'{"default": {"django": {"version": "*"}}, "develop": {}}'), ("Pipfile.lock", b"[]"),
    ("requirements.txt", "django==3.2.0\n".encode("utf-16-le")), ("requirements.txt", b"-r https://user:secret@example.com/base.txt?token=x\n"),
    ("requirements.txt", b"-r base.txt\n")])
def test_a_gate_does_not_pass_over_a_lock_file_that_does_not_read_whole(tmp_path, name, data):
    status, result = gated(tmp_path, {f"p/{name}": data, "p/package.json" if name in LOCKFILES else "p/x": '{"dependencies": {"lodash": "1"}}'})
    assert status == 4 and incomplete(result) == {"lockfiles_not_read": 1}
    said, = [w for w in result["warnings"] if f"app/p/{name}" in w]
    assert "secret" not in said and "token" not in said
    assert result["not_covered"] == {}      # it is there, though it was not read


@pytest.mark.parametrize("name, data", [
    ("package-lock.json", b'{"name": "x", "lockfileVersion": 3, "requires": true, "packages": {}}'),
    ("package-lock.json", b'{"name": "x", "version": "1.0.0", "lockfileVersion": 1}'),
    ("yarn.lock", b"# yarn lockfile v1\n\n\n"), ("yarn.lock", b""), ("pnpm-lock.yaml", b"lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .: {}\n"),
    ("poetry.lock", b'package = []\n\n[metadata]\nlock-version = "2.0"\ncontent-hash = "x"\n'), ("uv.lock", b'version = 1\nrequires-python = ">=3.12"\n'),
    ("pdm.lock", b'[metadata]\nlock_version = "4.5.0"\n'), ("pylock.toml", b'lock-version = "1.0"\ncreated-by = "x"\npackages = []\n'),
    ("Pipfile.lock", b'{"_meta": {}, "default": {}, "develop": {}}'), ("requirements.txt", b"# nothing yet\n")])
def test_the_lock_file_of_a_project_that_needs_nothing_was_read(tmp_path, name, data):
    status, result = gated(tmp_path, {f"p/{name}": data})
    assert status == 0 and incomplete(result) == {} and not any(f"p/{name}" in w for w in result["warnings"])


YARN_CLASSIC = """# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


body-parser@1.19.0:
  version "1.19.0"
  resolved "https://registry.yarnpkg.com/body-parser/-/body-parser-1.19.0.tgz#96b2709e57c9c4e09a6fd66a8fd979844f69f08a"
  dependencies:
    qs "6.7.0"

express@^4.17.0:
  version "4.17.1"
  resolved "https://registry.yarnpkg.com/express/-/express-4.17.1.tgz#4491fc38605cf51f8629d39c2b5d026f98a4c134"
  dependencies:
    body-parser "1.19.0"
    qs "6.7.0"

qs@6.7.0:
  version "6.7.0"
  resolved "https://registry.yarnpkg.com/qs/-/qs-6.7.0.tgz#41dc1a015e3d581f1621776be31afb2876a9b1bc"
"""
YARN_BERRY = """# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"body-parser@npm:1.19.0":
  version: 1.19.0
  resolution: "body-parser@npm:1.19.0"
  dependencies:
    qs: "npm:6.7.0"
  languageName: node
  linkType: hard

"qs@npm:6.7.0":
  version: 6.7.0
  resolution: "qs@npm:6.7.0"
  languageName: node
  linkType: hard

"shop@workspace:.":
  version: 0.0.0-use.local
  resolution: "shop@workspace:."
  dependencies:
    body-parser: "npm:1.19.0"
  languageName: unknown
  linkType: soft
"""
PNPM_9 = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      body-parser:
        specifier: ^1.19.0
        version: 1.19.0(@types/node@20.1.0)

packages:

  '@types/node@20.1.0':
    resolution: {integrity: sha512-aa}

  body-parser@1.19.0:
    resolution: {integrity: sha512-bb}

  qs@6.7.0:
    resolution: {integrity: sha512-cc}

snapshots:

  '@types/node@20.1.0': {}

  body-parser@1.19.0(@types/node@20.1.0):
    dependencies:
      '@types/node': 20.1.0
      qs: 6.7.0

  qs@6.7.0: {}
"""
PNPM_6 = """lockfileVersion: '6.0'

dependencies:
  body-parser:
    specifier: ^1.19.0
    version: 1.19.0(@types/node@20.1.0)
  qs:
    specifier: ^6.7.0
    version: 6.7.0

packages:

  /@types/node@20.1.0:
    resolution: {integrity: sha512-aa}
    dev: false

  /body-parser@1.19.0(@types/node@20.1.0):
    resolution: {integrity: sha512-bb}
    dependencies:
      '@types/node': 20.1.0
      qs: 6.7.0
    dev: false

  /qs@6.7.0:
    resolution: {integrity: sha512-cc}
    dev: false
"""
PNPM_5 = """lockfileVersion: 5.4

specifiers:
  body-parser: ^1.19.0
  qs: ^6.7.0

dependencies:
  body-parser: 1.19.0_@types+node@20.1.0
  qs: 6.7.0

packages:

  /@types/node/20.1.0:
    resolution: {integrity: sha512-aa}
    dev: false

  /body-parser/1.19.0_@types+node@20.1.0:
    resolution: {integrity: sha512-bb}
    dependencies:
      '@types/node': 20.1.0
      qs: 6.7.0
    dev: false

  /qs/6.7.0:
    resolution: {integrity: sha512-cc}
    dev: false
"""
POETRY = """[[package]]
name = "django"
version = "3.2.0"
description = "A high-level Python web framework."
optional = false
python-versions = ">=3.6"

[package.dependencies]
sqlparse = ">=0.2.2"

[[package]]
name = "sqlparse"
version = "0.4.1"
description = "Non-validating SQL parser"
optional = false
python-versions = ">=3.5"

[metadata]
lock-version = "2.0"
python-versions = "^3.10"
content-hash = "5e5c"
"""
UV = """version = 1
requires-python = ">=3.12"

[[package]]
name = "django"
version = "3.2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "sqlparse" },
]

[[package]]
name = "shop"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "django" },
]

[[package]]
name = "sqlparse"
version = "0.4.1"
source = { registry = "https://pypi.org/simple" }
"""
PDM = """# This file is @generated by PDM.

[metadata]
groups = ["default"]
strategy = ["cross_platform"]
lock_version = "4.5.0"

[[package]]
name = "django"
version = "3.2.0"
requires_python = ">=3.6"
summary = "A high-level Python web framework."
groups = ["default"]
dependencies = [
    "backports-zoneinfo; python_version < \\"3.9\\"",
    "sqlparse>=0.2.2",
]

[[package]]
name = "sqlparse"
version = "0.4.1"
requires_python = ">=3.5"
summary = "Non-validating SQL parser"
groups = ["default"]
"""


@pytest.mark.parametrize("name, text, first", [
    ("yarn.lock", YARN_CLASSIC, "  dependencies:\n    qs"), ("yarn.lock", YARN_BERRY, "  dependencies:\n    qs"),
    ("pnpm-lock.yaml", PNPM_9, "        version: 1.19.0"), ("pnpm-lock.yaml", PNPM_6, "    version: 1.19.0"),
    ("pnpm-lock.yaml", PNPM_5, "specifiers:\n"), ("poetry.lock", POETRY, "[[package]]"),
    ("uv.lock", UV, "dependencies = ["), ("pdm.lock", PDM, "dependencies = [")])
def test_a_lock_file_that_was_cut_short_is_told_wherever_the_cut_is(name, text, first):
    """A copy that was broken off reads like a shorter one: it names packages that it does not list."""
    module = npm if name in LOCKFILES else pypi
    whole = module.parse(name, text.encode())
    assert len(named(whole)) >= 2 and not whole.problem
    start = text.index(first) + len(first)
    lines = [at + 1 for at in range(start, len(text)) if text[at] == "\n"]
    for at in lines:
        found = module.parse(name, text[:at].encode())
        assert found.problem or named(found) == named(whole), text[:at]
    assert len(lines) > 5


COMMIT = "1234567890abcdef1234567890abcdef12345678"


@pytest.mark.parametrize("name, text", [
    *[("pnpm-lock.yaml", f"""lockfileVersion: '6.0'

dependencies:
  lib:
    specifier: ^1.0.0
    version: {key}
  vue-lib:
    specifier: ^2.0.0
    version: 2.0.0(@scope/peer@3.0.0)

packages:

  /@scope/peer@3.0.0:
    resolution: {{integrity: sha512-a}}
    dev: false

  /vue-lib@2.0.0(@scope/peer@3.0.0):
    resolution: {{integrity: sha512-a}}
    dependencies:
      '@scope/peer': 3.0.0
    dev: false

  {key}:
    resolution: {{integrity: sha512-a}}
    name: lib
    version: 1.0.0
    dev: false
""") for key in ("localhost:4873/lib@1.0.0", "registry.corp.example/@scope/lib@1.0.0", f"github.com/example/lib/{COMMIT}",
                 f"git@git.corp.example+team/lib/{COMMIT}", f"git+https://git.corp.example/team/lib.git#{COMMIT}",
                 "/other@1.0.0", "/@scope/other@1.0.0(@scope/peer@3.0.0)", "file:../lib")],
    # A package of the registry that needs one of the repository's own: yarn 1 has no entry for that, nor has pdm for the
    # project itself.
    ("yarn.lock", """# yarn lockfile v1


"@acme/ext@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@acme/ext/-/ext-1.0.0.tgz#1111111111111111111111111111111111111111"
  dependencies:
    "@acme/core" "^1.0.0"
    acme "^1.0.0"

acme-tools@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/acme-tools/-/acme-tools-1.0.0.tgz#1111111111111111111111111111111111111111"

zod@^3.0.0:
  version "3.0.0"
  resolved "https://registry.yarnpkg.com/zod/-/zod-3.0.0.tgz#1111111111111111111111111111111111111111"
"""),
    ("pdm.lock", """[metadata]
groups = ["default"]
lock_version = "4.5.0"

[[package]]
name = "acme-plugin"
version = "1.0.0"
dependencies = [
    "Acme.App>=1.0.0",
]
""")])
def test_a_lock_file_that_names_what_its_tool_does_not_list_was_not_cut_short(name, text):
    found = (npm if name in LOCKFILES else pypi).parse(name, text.encode())
    assert not found.problem and len(found.packages) + len(found.left_out) >= 1


def test_a_pnpm_lock_that_ends_before_what_a_package_needs_is_told():
    """Its packages are all there, and what needs which, so what is only for development, is not."""
    start = PNPM_9.index("snapshots:")
    entries = [at for at in range(start, len(PNPM_9)) if PNPM_9.startswith("\n\n", at)]
    assert len(entries) >= 3
    for at in entries:
        found = npm.parse("pnpm-lock.yaml", PNPM_9[:at + 1].encode())
        assert "before what its packages need" in found.problem and len(found.packages) == 3


def test_a_gate_does_not_pass_over_a_lock_file_that_was_cut_short(tmp_path):
    status, result = gated(tmp_path, {"p/yarn.lock": YARN_CLASSIC[:YARN_CLASSIC.index("qs@6.7.0:")]})
    assert status == 4 and incomplete(result) == {"lockfiles_not_read": 1}
    assert {c["name"] for c in result["components"]} >= {"body-parser", "express"}      # what is there is reported
    said, = [w for w in result["warnings"] if "app/p/yarn.lock" in w]
    assert "qs" in said and "does not list" in said


def test_a_lock_file_of_npm_s_with_the_older_list_alone_is_read():
    text = b'{"lockfileVersion": 2, "dependencies": {"lodash": {"version": "4.17.20"}}}'
    assert named(npm.parse("package-lock.json", text)) == {("lodash", "4.17.20")} and not npm.parse("package-lock.json", text).problem


def test_lock_files_with_a_byte_order_mark_are_read():
    mark = b"\xef\xbb\xbf"
    assert named(npm.parse("package-lock.json", mark + lock())) == {("lodash", "4.17.20")}
    assert named(npm.parse("yarn.lock", mark + (CLASSIC % ("a", "1.0.0", "a", "a", "1.0.0")).encode())) == {("a", "1.0.0")}
    assert named(npm.parse("package.json", mark + b'{"name": "a", "version": "1.0.0"}')) == {("a", "1.0.0")}
    assert named(npm.parse("package-lock.json", lock().decode().encode("utf-16"))) == {("lodash", "4.17.20")}


def test_a_long_key_of_a_berry_lock_file_is_read():
    # Past 1024 characters it is written after "? ", and what it holds after ": ".
    text = BERRY % '? "lodash@npm:^4.17.0, lodash@npm:^4.17.15"\n: version: 4.17.20\n  resolution: "lodash@npm:4.17.20"\n'
    found = npm.parse("yarn.lock", text.encode())
    assert named(found) == {("picocolors", "1.1.1"), ("lodash", "4.17.20")} and not found.problem


def test_what_is_read_before_the_problem_is_still_reported(tmp_path):
    conflict = "<<<<<<< HEAD\n%s=======\n%s>>>>>>> main\n" % tuple(CLASSIC % ("lodash", v, "lodash", "lodash", v) for v in ("4.17.20", "4.17.21"))
    status, result = gated(tmp_path, {"p/yarn.lock": CLASSIC % ("a", "1.0.0", "a", "a", "1.0.0") + conflict})
    assert status == 3 and incomplete(result)["lockfiles_not_read"] == 1


def test_only_the_requirements_file_that_takes_in_one_that_is_not_there_was_not_read_whole(tmp_path):
    status, result = gated(tmp_path, {"requirements.txt": "-r requirements/base.txt\n", "requirements/base.txt": "six==1.16.0\n",
                                      "requirements-dev.txt": "-r absent.txt\n"})
    assert status == 4 and incomplete(result) == {"lockfiles_not_read": 1, "requirements_not_looked_up": 1}
    warning = next(w for w in result["warnings"] if "not read" in w and "absent.txt" in w)
    assert "requirements-dev.txt takes in" in warning and "base.txt" not in warning


def test_a_requirements_file_named_in_quotes_is_taken_in(tmp_path):
    assert gated(tmp_path, {"p/requirements.txt": '-r "requirements base.txt"\n', "p/requirements base.txt": "a==1.0\n"})[0] == 0
    status, result = gated(tmp_path, {"p/requirements.txt": "-r 'other base.txt'\n"})
    assert status == 4 and any("p/other base.txt" in w for w in result["warnings"])


def test_a_requirement_that_pip_would_refuse_is_one_without_a_version():
    found = pypi.parse("requirements.txt", b"django 3.2.0\nflask == 2.0\n")
    assert named(found) == {("flask", "2.0")} and found.unpinned == ["django 3.2.0"]


# ---- installed packages ----

@pytest.mark.parametrize("name, data", [
    ("p/node_modules/lodash/package.json", b'{"name": "lodash", "version": "4.17.20"'),
    ("p/site-packages/django-3.2.dist-info/METADATA", b"Name-broken\n")])
def test_a_gate_does_not_pass_over_an_installed_package_that_was_not_read(tmp_path, name, data):
    status, result = gated(tmp_path, {name: data})
    assert status == 4 and incomplete(result) == {"files_not_read": 1}
    assert any(name in w for w in result["warnings"])


def test_a_package_json_below_an_installed_package_that_states_no_version_is_no_package(tmp_path):
    status, result = gated(tmp_path, {"p/node_modules/a/esm/package.json": '{"type": "module"}'})
    assert status == 0 and incomplete(result) == {}


def test_a_project_whose_package_json_is_broken_is_not_covered(tmp_path):
    _, result = gated(tmp_path, {"p/package.json": '{"name": "x", "dependencies": {"lodash": "^4.17.0"}'})
    assert result["not_covered"] == {"npm": ["app/p/package.json"]}


@pytest.mark.parametrize("name, text", [
    ("pnpm-lock.yaml", "<html><body>502 Bad Gateway</body></html>\n"), ("pnpm-lock.yaml", "packages:\n"),
    ("package-lock.json", '{"error": "access denied"}\n'), ("npm-shrinkwrap.json", '{"message": "not found", "code": 404}')])
def test_a_small_file_that_is_no_lock_file_is_not_read(tmp_path, name, text):
    status, result = gated(tmp_path, {f"svc/{name}": text})
    assert status == 4 and incomplete(result) == {"lockfiles_not_read": 1}
    assert result["lockfiles_without_packages"] == []       # what it lists is not known


@pytest.mark.parametrize("name, text", [
    ("pnpm-lock.yaml", ""), ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n"), ("package-lock.json", "{}"),
    ("package-lock.json", '{"name": "a", "version": "1.0.0", "lockfileVersion": 1}'), ("npm-shrinkwrap.json", '{"name": "a", "version": "1.0.0"}'),
    ("yarn.lock", "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n"),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/lib": {"version": "1.0.0", '
                          '"resolved": "git+ssh://git@github.com/example/lib.git#0a1b2c"}}}')])
def test_the_lock_file_of_a_project_that_needs_nothing_is_read(tmp_path, name, text):
    status, result = gated(tmp_path, {f"svc/{name}": text})
    assert status == 0 and incomplete(result) == {}
    assert result["lockfiles_without_packages"] == [f"app/svc/{name}"]


def test_a_whiteout_is_not_the_file_it_removes(tmp_path):
    """In the layers of an image that is not whole, which are read as the tars they are."""
    layer = make_tar({"app/.wh.lib-1.0.jar": b""})
    (tmp_path / "image.tar").write_bytes(make_tar({
        "manifest.json": json.dumps([{"Config": "c.json", "Layers": ["a/layer.tar", "b/layer.tar"]}]), "a/layer.tar": layer}))
    walker = Walker()
    assert list(walker.walk(tmp_path / "image.tar")) == [] and walker.not_read == ["image.tar"]


RYE = """# generated by rye
# use `rye lock` or `rye sync` to update this lockfile
#
# last locked with the following flags:
#   pre: false
#   universal: false

-e file:.
asgiref==3.7.2
    # via django
django==3.2.0
    # via app
sqlparse==0.4.1
    # via django
"""


PEX_LOCK = json.dumps({"allow_builds": True, "constraints": [], "locked_resolves": [{"locked_requirements": [{
    "artifacts": [{"algorithm": "sha256", "hash": "ab" * 32, "url": "https://files.pythonhosted.org/packages/9f/2c/PyYAML-5.3.tar.gz"}],
    "project_name": "pyyaml", "requires_dists": [], "requires_python": ">=2.7", "version": "5.3"}], "platform_tag": None}],
    "pex_version": "2.1.111", "requirements": ["pyyaml==5.3"], "requires_python": ["==3.8.*"], "style": "universal"}, indent=2)
OF_PANTS = """// This lockfile was autogenerated by Pants. To regenerate, run:
//
//    pants generate-lockfiles --resolve=python-default
//
// --- BEGIN PANTS LOCKFILE METADATA: DO NOT EDIT OR REMOVE ---
// {
//   "version": 3,
//   "generated_with_requirements": [
//     "pyyaml==5.3"
//   ]
// }
// --- END PANTS LOCKFILE METADATA ---

"""


@pytest.mark.parametrize("name", ["requirements.lock", "requirements/python-default.lock"])
@pytest.mark.parametrize("data", [PEX_LOCK, OF_PANTS + PEX_LOCK, json.dumps(json.loads(PEX_LOCK))])
def test_a_lock_file_of_pants_that_is_called_like_a_list_of_requirements_is_one_that_is_not_read(tmp_path, name, data):
    status, result = gated(tmp_path, {name: data})
    assert (status, result["not_read"]) == (4, [f"app/{name}"])
    assert [warning for warning in result["warnings"] if warning.startswith(f"app/{name}: holds JSON")]
    assert result["from_a_folder"] == result["unpinned_requirements"] == []


@pytest.mark.parametrize("name", ["api/requirements.lock", "api/requirements-dev.lock", "requirements/base.lock", "vendor/requirements.txt"])
def test_a_gate_does_not_pass_over_requirements_by_another_name(tmp_path, name):
    """Rye calls its lock files so, and others what they write with ``pip freeze``. A service can be called vendor."""
    status, result = gated(tmp_path, {name: RYE})
    django, = (item for item in result["components"] if item["name"] == "django")
    assert (status, django["version"], django["vulnerabilities"], django["locations"]) == (3, "3.2.0", ["PYSEC-django"], [f"app/{name}"])
    assert len(result["components"]) == 4 and "files_not_read" not in incomplete(result)


def test_rye_projects_have_what_their_lock_file_lists(tmp_path):
    project = '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["django>=3.2"]\n[tool.rye]\nmanaged = true\n'
    _, result = gated(tmp_path, {"api/pyproject.toml": project, "api/requirements.lock": RYE, "api/requirements-dev.lock": RYE})
    assert (result["not_covered"], result["missing_dependencies"], result["unpinned_requirements"]) == ({}, {}, [])
    assert "requirements_not_looked_up" not in incomplete(result)       # Rye writes all that is installed


def test_the_lock_file_of_a_helm_chart_is_no_list_of_python_packages(tmp_path):
    chart = ("dependencies:\n- name: postgresql\n  repository: https://charts.example.org/stable\n  version: 8.1.0\n"
             "digest: sha256:0b2c\ngenerated: \"2020-01-07T09:15:23Z\"\n")
    status, result = gated(tmp_path, {"chart/requirements.lock": chart, "chart/requirements.yaml": chart})
    assert (status, incomplete(result), result["unpinned_requirements"]) == (0, {}, [])
    assert not [warning for warning in result["warnings"] if "requirements" in warning]


@pytest.mark.parametrize("content", [b"", make_zip({})])
def test_a_jar_with_nothing_in_it_is_no_published_one(tmp_path, content):
    """Some project published an empty file, and every other that a copy left empty has its digest."""
    asked = []

    def published(method, url, body):
        asked.append(url)
        return {"results": [{"version": {"versionKey": {"system": "MAVEN", "name": "org.empty:nothing", "version": "1.0"},
                                         "licenses": []}}]}
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "snakeyaml-1.33.jar").write_bytes(content)
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"hash.value=": published, "": {"response": {"docs": []}}}),
              sleep=lambda s: None)
    result = scan([tmp_path / "app"], net, Options(), log=lambda m: None)
    assert not asked and not result["components"]
    assert [item["locations"] for item in result["unidentified"]] == [["app/snakeyaml-1.33.jar"]]
