"""What a file in a zip is called, when the zip does not say in which encoding its names are."""
import io
import json
import os
import posixpath
import struct
import warnings
import zipfile
import zlib

import pytest

from binwitness import archive, cli, maven, same_places, zip_names
from binwitness.archive import Walker, listed_once, open_zip
from binwitness.comparison import compare_results

from helpers import make_jar
from test_comparison import result

MARKED = 0x800


def field(name: str | bytes, raw: bytes, version: int = 1, crc: int | None = None) -> bytes:
    """The extra field that has a name in UTF-8 beside the one in the encoding of the machine it was packed on."""
    name = name.encode() if isinstance(name, str) else name
    return struct.pack("<HHBL", 0x7075, 5 + len(name), version, zlib.crc32(raw) if crc is None else crc) + name


def packed(*entries: tuple) -> bytes:
    """A zip of (name as bytes, content[, flags[, extra field]]), as whoever packed it wrote them."""
    local, directory = b"", b""
    for raw, content, *more in entries:
        content = content.encode() if isinstance(content, str) else content
        flags, extra = [*more, *(0, b"")[len(more):]]
        about = struct.pack("<4H3L2H", flags, 0, 0, 0x21, zlib.crc32(content), len(content), len(content), len(raw), len(extra))
        directory += b"PK\x01\x02" + struct.pack("<2H", 20, 20) + about + struct.pack("<3H2L", 0, 0, 0, 0, len(local)) + raw + extra
        local += b"PK\x03\x04" + struct.pack("<H", 20) + about + raw + extra + content
    return local + directory + b"PK\x05\x06" + struct.pack("<4H2LH", 0, 0, len(entries), len(entries), len(directory), len(local), 0)


def names(data: bytes) -> list[str]:
    with open_zip(data) as archive:
        for info in archive.infolist():
            if not info.is_dir():
                assert archive.read(info) == archive.read(info.filename)        # by its name as well as by what it is
        return archive.namelist()


@pytest.mark.parametrize("encoding, flags, with_field", [
    ("utf-8", MARKED, False), ("utf-8", 0, False), ("gbk", 0, True), ("gbk", 0, False), ("utf-8", 0, True)])
def test_a_chinese_name_is_read_however_the_zip_has_it(encoding, flags, with_field):
    told = ["项目源代码/", "项目源代码/后端/说明文档.txt", "项目源代码/lib/a-1.0.0.jar"]
    made = packed(*((name.encode(encoding), "" if name.endswith("/") else name, flags, field(name, name.encode(encoding)) if with_field else b"") for name in told))
    assert names(made) == told


@pytest.mark.parametrize("name", ["größe/a.txt", "설계/a.txt", "デザイン/a.txt", "Проект/a.txt", "中/a.txt"])
def test_other_languages_are_read_as_well_where_the_bytes_are_utf_8(name):
    assert names(packed((name.encode(), "x"))) == [name]


@pytest.mark.parametrize("name, encoding", [
    ("한국어/설계.txt", "euc_kr"), ("테스트/a.txt", "euc_kr"), ("日本語/テスト.txt", "shift_jis"), ("ﾃｽﾄ/a.txt", "shift_jis"), ("測試資料/a.txt", "big5"),
    ("größe/a.txt", "cp850"), ("ÉTÉ/à.txt", "cp1252"), ("Проект/a.txt", "cp866"), ("軟件.txt", "big5"),
    ("résumé/a.txt", "utf-8"), ("目录/a.txt", "gbk"), ("Того/a.txt", "utf-8"), ("欧元/a.txt", "gbk"),       # each is either
    ("軟件/a.txt", "gbk")])              # the long forms of the characters are none of GB 2312
def test_a_name_that_could_be_in_more_than_one_encoding_stays_as_it_was(name, encoding):
    raw = name.encode(encoding)
    assert names(packed((raw, "x"))) == [raw.decode("cp437")]


def test_the_names_of_one_zip_are_in_one_encoding():
    one, other = "测试文档/a.txt".encode("gbk"), "한국어.txt".encode("euc_kr")
    assert names(packed((one, "x"))) == ["测试文档/a.txt"]
    mixed = packed((one, "x"), ("größe.txt".encode("cp850"), "y"))
    assert names(mixed) == [one.decode("cp437"), "größe.txt".encode("cp850").decode("cp437")]
    # Names that are marked, or have the field, say nothing of those that do not; nor does what is in a zip of the one it is in.
    assert names(packed((one, "x"), ("설계.txt".encode(), "y", MARKED), (other, "z", 0, field("한국어.txt", other)))) == [
        "测试文档/a.txt", "설계.txt", "한국어.txt"]


def test_a_character_of_the_second_level_is_no_reason_against_gbk():
    assert names(packed(("深圳项目/需求①（终稿）.txt".encode("gbk"), "x"))) == ["深圳项目/需求①（终稿）.txt"]


def test_a_backslash_that_is_half_a_character_is_no_folder():
    raw = "乗換/a.txt".encode("gbk")
    assert b"\\" in raw
    with open_zip(packed((raw, "x", 0, field("乗換/a.txt", raw)))) as archive:
        assert [name for name, _ in listed_once(archive)] == ["乗換/a.txt"]


def test_the_field_has_the_name_where_the_encoding_of_the_machine_had_no_such_letters():
    for raw, name in ((b"????/a.txt", "项目文档/a.txt"), (b"____/a.txt", "项目文档/a.txt"), ("测试??.txt".encode("gbk"), "测试한글.txt"),
                      (b"??.txt", "\U0001f600.txt")):
        assert names(packed((raw, "x", 0, field(name, raw)))) == [name]


@pytest.mark.parametrize("name", ["__MACOSX/a.jar", "../../a.jar", "a.txt", "项目/a.jar", "", "a.jar\0", "lib/a.jar"])
def test_the_field_cannot_give_a_file_another_name(name):
    assert names(packed((b"a.jar", "x", 0, field(name, b"a.jar")))) == ["a.jar"]


def test_no_character_of_ascii_is_another_one_in_the_field():
    """Some Japanese encodings have the yen sign where the others have the backslash."""
    for raw, name in ((b"x\\pom.xml", "x¥pom.xml"), (b"x~1/pom.xml", "x‾1/pom.xml"), (b"x_pom.xml", "x?pom.xml"), (b"x?pom.xml", "x_pom.xml")):
        assert names(packed((raw, "x", 0, field(name, raw)))) == [raw.decode().replace(os.sep, "/")]        # as zipfile has it on Windows
    letters = "".join(map(chr, (*range(0x80, 0xD800), *range(0xE000, 0x10000))))
    for encoding in zip_names.OF_MACHINES:
        assert not any(letter.isascii() for letter in letters.encode(encoding, "ignore").decode(encoding))


@pytest.mark.parametrize("broken", [
    {"crc": 1}, {"version": 2}, {"name": b"\xff\xfe"}, {"name": ""}, {"name": "项目.txt"}, {"name": "目\n录.txt"}, None])
def test_a_field_that_cannot_be_right_is_as_good_as_none(broken):
    raw = "目录.txt".encode("gbk")           # which nobody could tell without the field
    broken = struct.pack("<HH", 0x7075, 2) + b"\1\0" if broken is None else field(**{"name": "目录.txt", "raw": raw, **broken})
    right, other = field("目录.txt", raw), struct.pack("<HHB", 0x5455, 1, 0)
    for fields in (broken, broken + other, broken + broken):
        assert names(packed((raw, "x", 0, fields), (b"b.txt", "y"))) == [raw.decode("cp437"), "b.txt"]
    assert names(packed((raw, "x", 0, other + right))) == ["目录.txt"]


@pytest.mark.parametrize("broken", [{"crc": 1}, {"version": 2}, {"name": b"\xff\xfe"}, {"name": ""}, {"name": "项目.txt"}])
def test_the_field_that_is_right_counts_beside_one_that_is_not(broken):
    raw = "目录.txt".encode("gbk")
    broken, right = field(**{"name": "目录.txt", "raw": raw, **broken}), field("目录.txt", raw)
    assert names(packed((raw, "x", 0, broken + right))) == names(packed((raw, "x", 0, right + broken))) == ["目录.txt"]


def test_a_name_that_is_marked_is_the_one():
    raw = "项目.txt".encode()
    assert names(packed((raw, "x", MARKED, field("别的.txt", raw)))) == ["项目.txt"]


def test_no_two_files_become_one():
    raw = "项目/a.txt".encode()
    assert names(packed((raw, "one", MARKED), (raw, "two"))) == ["项目/a.txt", raw.decode("cp437")]
    # A name ends where it has a zero byte.
    assert names(packed(("项目.jar".encode(), "one"), ("项目.jar\0x".encode(), "two", MARKED))) == ["项目.jar".encode().decode("cp437"), "项目.jar"]
    assert names(packed(("项目源代码.jar\0x".encode("gbk"), "one"))) == ["项目源代码.jar"]
    # Two that had one name before have one now, and the later is the one that counts.
    assert names(packed((raw, "one"), (raw, "one"))) == ["项目/a.txt"] * 2


def test_what_was_guessed_is_said_once_for_each_zip(tmp_path):
    inner = packed(("测试资料/a.txt".encode("gbk"), "x"), ("测试资料/b.txt".encode("gbk"), "x"))
    (tmp_path / "delivery.zip").write_bytes(packed(("项目源代码/一.zip".encode("gbk"), inner), ("项目源代码/说明.txt".encode("gbk"), "x")))
    (tmp_path / "mac.zip").write_bytes(packed(("项目源代码/说明.txt".encode(), "x")))
    walker = Walker()
    list(walker.walk(tmp_path, "in"))
    assert walker.read_as_gbk == {"in/delivery.zip": 2, "in/delivery.zip!/项目源代码/一.zip": 2}
    assert cli.main(["scan", str(tmp_path), "--offline", "--no-vulns", "-o", str(tmp_path / "out")]) in (0, 4)
    told = [w for w in json.loads((tmp_path / "out/binwitness.json").read_text("utf-8"))["warnings"] if "GBK" in w]
    assert len(told) == 2 and told[0].startswith(f"{tmp_path.name}/delivery.zip: ")


def test_the_result_is_the_same_however_the_names_are_written(tmp_path, monkeypatch):
    jar, results = make_jar("g", "a", "1.0.0"), []
    for encoding, flags in (("utf-8", MARKED), ("utf-8", 0), ("gbk", 0)):
        (tmp_path / encoding / str(flags) / "in").mkdir(parents=True)
        monkeypatch.chdir(tmp_path / encoding / str(flags))
        open("in/d.zip", "wb").write(packed(*((f"项目源代码/{name}".encode(encoding), data, flags) for name, data in (
            ("后端/a.jar", jar), ("前端/package.json", '{"name": "x", "dependencies": {"left-pad": "^1.0.0"}}'), ("说明.txt", "x")))))
        code = cli.main(["scan", "in", "--offline", "--no-vulns", "-o", "out"])
        told = json.loads(open("out/binwitness.json", encoding="utf-8").read())
        for kind in ("warnings", "warnings_coded"):
            told[kind] = [w for w in told[kind] if "gbk" not in str(w).lower()]
        results.append((code, {key: held for key, held in told.items() if key not in ("started", "finished", "identity", "inputs", "inventory_sha256")}))
    assert "项目源代码/后端/a.jar" in json.dumps(results[0][1], ensure_ascii=False)
    for later in results[1:]:
        assert later[0] == results[0][0]
        assert {key for key in later[1] if later[1][key] != results[0][1].get(key)} == set()


def test_a_digit_of_another_script_is_no_number_of_a_library(tmp_path):
    inner = packed((b"a.jar", make_jar("org.demo", "a", "1.0.0")))
    (tmp_path / "d.zip").write_bytes(packed(("附件.１".encode(), inner), (b"libc.so.6", inner)))
    assert [item.location for item in Walker().walk(tmp_path / "d.zip", "d.zip")] == ["d.zip!/附件.１!/a.jar"]


def test_an_empty_field_is_as_good_as_none():
    raw = "项目.txt".encode()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        archive.say_nothing_of_empty_fields()
        assert names(packed((raw, "x", 0, field("", raw)))) == ["项目.txt"]


def test_what_is_left_out_by_its_chinese_name_is_left_out(tmp_path):
    jar = make_jar("g", "a", "1.0.0")
    for encoding in ("utf-8", "gbk"):
        (tmp_path / "d.zip").write_bytes(packed(("项目源代码/测试/a.jar".encode(encoding), jar), ("项目源代码/正式/a.jar".encode(encoding), jar)))
        assert [item.location for item in Walker(exclude=("*/测试/*",)).walk(tmp_path / "d.zip", "d.zip")] == ["d.zip!/项目源代码/正式/a.jar"]


@pytest.mark.parametrize("encoding, extra", [("utf-8", False), ("gbk", False), ("gbk", True)])
def test_a_jar_is_the_same_as_the_published_one_by_the_names_of_both(encoding, extra):
    raw = "测试资料/说明.txt".encode(encoding)
    made = packed((raw, "x", 0, field("测试资料/说明.txt", raw) if extra else b""), (b"a\\B.class", "y"))
    local = {name: value for name, value in maven._central_directory(None, "u", made).items()}
    assert set(local) == {"测试资料/说明.txt", "a/B.class"}
    with open_zip(made) as archive:
        assert {name for name, _ in listed_once(archive)} == set(local)


# ---- a result of a version that read such names otherwise --------------------------------------------------

def scans(old_folder: str, new_folder: str, upgraded: bool, version: str = "1.22.1", **options):
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], **options)
    new = result(["npm:a@2.0.0"] if upgraded else [], **options)
    for scan, folder, made_by in ((old, old_folder, version), (new, new_folder, "1.23.0")):
        scan["tool"] = {"name": "binwitness", "version": made_by}
        for item in scan["components"]:
            item.update(ecosystem="maven", locations=[f"release!/{folder}/lib/a-{item['version']}.jar"])
    return old, new


def garbled(name: str, encoding: str) -> str:
    return name.encode(encoding).decode("cp437")


@pytest.mark.parametrize("encoding", ["utf-8", "gbk"])
@pytest.mark.parametrize("upgraded", [True, False])
@pytest.mark.parametrize("more", [{}, {"exclude": ["*/项目源代码/lib/a-1*"]}, {"not_read": ["release!/docs/readme.zip"]},
                                  {"not_read": ["release!/项目源代码/lib/a-1.0.0.jar"]}, {"exclude": ["release!/项目源代码"]}])
def test_an_earlier_result_is_compared_as_if_its_names_had_been_right(encoding, upgraded, more):
    options = {"exclude": more["exclude"]} if "exclude" in more else {}

    def told(folder):
        old, new = scans(folder, "项目源代码", upgraded, **options)
        before = json.dumps(old)
        found = compare_results(old, new | {k: v for k, v in more.items() if k != "exclude"})
        assert json.dumps(old) == before
        return [(f["status"], f["reason"]) for f in found["findings"]]
    assert told(garbled("项目源代码", encoding)) == told("项目源代码")
    if more.get("exclude"):
        assert told(garbled("项目源代码", encoding)) == [("unconfirmed", "scanned-differently")]


@pytest.mark.parametrize("encoding", ["utf-8", "gbk", "cp932"])
@pytest.mark.parametrize("at", ["中文/js/jquery.js", "中文/js/bundle.js", "js/中文.js", "中文.zip!/js/bundle.js", "中文-1.0/js/bundle.js"])
@pytest.mark.parametrize("more", [{"unmatched_scripts": ["{}"]}, {"bundled_scripts": ["{}"]}, {"not_read": ["{}"]}, {}])
def test_what_is_still_there_and_not_recognised_is_not_fixed(encoding, at, more):
    def told(was_at):
        old, new = result(["npm:jquery@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:jquery@1.0.0"])]), result(["npm:b@1.0.0"])
        old["tool"]["version"], new["tool"]["version"] = "1.22.1", "1.23.0"
        now_at = at.replace("1.0", "2.0")
        for scan, its in ((old, was_at), (new, now_at)):
            for item in scan["components"]:
                item["locations"] = [f"release!/{its}" if item["name"] == "jquery" else f"release!/{posixpath.dirname(its)}/b.js"]
        before = json.dumps(old)
        found = compare_results(old, new | {kind: [f"release!/{now_at}"] for kind in more})
        assert json.dumps(old) == before
        return [(f["status"], f["reason"]) for f in found["findings"]]
    assert told("/".join(garbled(part, encoding) for part in at.split("/"))) == told(at)
    assert told(at)[0][0] == ("unconfirmed" if more else "fixed")


def test_what_was_left_out_by_the_name_it_had_before_counts_as_well():
    wrong = garbled("项目源代码", "gbk")
    old, new = scans(wrong, wrong, False, exclude=[f"*/{wrong}/*"])
    assert compare_results(old, new)["findings"][0]["reason"] == "scanned-differently"
    old, new = scans(wrong, "项目源代码", False, exclude=[f"*/{wrong}/*"])
    assert compare_results(old, new)["findings"][0]["reason"] == "scanned-differently"


def test_an_earlier_name_that_is_in_two_encodings_is_held_against_both():
    for name in ("目录", "résumé"):
        old, new = scans(garbled(name, "gbk" if name == "目录" else "utf-8"), name, True, exclude=[f"*/{name}/*"])
        assert compare_results(old, new)["findings"][0]["reason"] == "scanned-differently"


def test_only_names_in_zips_are_read_again():
    wrong = garbled("项目源代码", "utf-8")
    for version, at, reason in (("1.23.0", f"release!/{wrong}/lib", "scanned-differently"), ("1.22.1", f"release/{wrong}/lib", "version-changed")):
        old, new = scans("x", "x", True, version, exclude=["*/项目源代码/*"])
        for scan in (old, new):
            scan["inputs"] = [{"name": "release", "type": "file" if "!" in at else "directory"}]
            for item in scan["components"]:
                item["locations"] = [f"{at}/a-{item['version']}.jar"]
        assert compare_results(old, new)["findings"][0]["reason"] == reason


def of_a_script(at, exclude=(), made_by="1.22.1", before=(), **now):
    """What is said of jquery, which the old scan found at a place, by what the new one has."""
    old, new = result(["npm:jquery@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:jquery@1.0.0"])], exclude=list(exclude)), result(
        ["npm:b@1.0.0"], exclude=list(exclude))
    old["tool"]["version"], new["tool"]["version"] = made_by, "1.23.0"
    for scan in (old, new):
        for item in scan["components"]:
            item["locations"] = [f"release!/{at}" if item["name"] == "jquery" else "release!/lib/b.js"]
    found = [(f["status"], f["reason"]) for f in compare_results(old | dict(before), new | now)["findings"]]
    return found[0]


@pytest.mark.parametrize("archive, inside", [("gbk", "utf-8"), ("utf-8", "gbk"), ("gbk", "gbk"), ("cp932", "utf-8")])
def test_each_archive_has_an_encoding_of_its_own_to_what_was_left_out(archive, inside):
    for pattern in ("*目录.zip!/项目*", "*/项目/bundle.js", "*录.zip", "release!/??.zip!/??/*", "*[目项]/bundle.js"):
        if archive == "cp932":
            pattern = pattern.replace("录", "録")
        folder = "目録" if archive == "cp932" else "目录"
        assert of_a_script(f"{garbled(folder, archive)}.zip!/{garbled('项目', inside)}/bundle.js", [pattern]) == ("unconfirmed", "scanned-differently")
    for pattern in ("*目次.zip!/项目*", "*/项目/other.js", "*.zip!/??/other.js"):
        assert of_a_script(f"{garbled(folder, archive)}.zip!/{garbled('项目', inside)}/bundle.js", [pattern]) == ("fixed", "component-removed")


def test_a_garbled_name_that_is_still_there_in_another_archive_says_nothing_of_this_one():
    wrong = garbled("项目资料", "gbk")
    assert of_a_script(f"a.zip!/{wrong}/bundle.js", unmatched_scripts=["release!/a.zip!/项目资料/bundle.js", f"release!/b.zip!/{wrong}/other.js"]) == (
        "unconfirmed", "file-unidentified")


@pytest.mark.parametrize("was_at", ["__", "??", garbled("乗換", "gbk").replace("\\", "/"), garbled("乗換", "cp932").replace("\\", "/")])
def test_a_name_that_was_not_whole_is_found_again(was_at):
    now = "项目" if was_at in ("__", "??") else "乗換"
    assert of_a_script(f"{was_at}/bundle.js", unmatched_scripts=[f"release!/{now}/bundle.js"]) == ("unconfirmed", "file-unidentified")
    assert of_a_script(f"{was_at}/bundle.js", unmatched_scripts=["release!/别的/other.js"] * (now == "乗換")) == ("fixed", "component-removed")
    # Which of two it is now cannot be told, but one it may be.
    if now == "项目":
        assert of_a_script(f"{was_at}/bundle.js", unmatched_scripts=["release!/项目/bundle.js", "release!/文档/bundle.js"]) == ("unconfirmed", "file-unidentified")
        assert of_a_script(f"{was_at}-1.0/bundle.js", unmatched_scripts=["release!/项目-2.0/bundle.js"]) == ("unconfirmed", "file-unidentified")


@pytest.mark.parametrize("made_by", ["1.22.1", "1.23.0", "2.0.0"])
def test_a_name_is_found_again_whichever_of_the_two_scans_could_not_read_it(made_by):
    wrong = garbled("目录", "gbk")
    for one, other in ((wrong, "目录"), ("目录", wrong), (wrong, wrong), (wrong, garbled("目录", "utf-8"))):
        assert of_a_script(f"{one}/bundle.js", made_by=made_by, unmatched_scripts=[f"release!/{other}/bundle.js"]) == ("unconfirmed", "file-unidentified")
        assert of_a_script(f"{one}/bundle.js", made_by=made_by, unmatched_scripts=[f"release!/{other}/other.js"]) == ("fixed", "component-removed")


@pytest.mark.parametrize("name", ["表", "機能", "表-{}", "表示-{}", "乗換-{}.zip!", "表.zip!"])
def test_a_name_with_the_byte_of_a_backslash_is_found_again_wherever_it_has_that(name):
    was, now = name.format("1.0"), name.format("2.0")
    wrong = garbled(was, "cp932").replace("\\", "/")
    assert of_a_script(f"{wrong}/js/bundle.js", unmatched_scripts=[f"release!/{now}/js/bundle.js"]) == ("unconfirmed", "file-unidentified")
    # Where a name with that byte ends is a guess, and all that was below it may be what is there.
    assert of_a_script(f"{wrong}/js/bundle.js", unmatched_scripts=[f"release!/{now}/js/other.js"]) == (
        ("unconfirmed", "file-unidentified") if "/" in wrong else ("fixed", "component-removed"))
    assert of_a_script(f"{wrong}/js/bundle.js", unmatched_scripts=["release!/lib/js/other.js"]) == ("fixed", "component-removed")
    wrong = garbled(now, "cp932").replace("\\", "/")
    assert of_a_script(f"{was}/js/bundle.js", unmatched_scripts=[f"release!/{wrong}/js/bundle.js"]) == ("unconfirmed", "file-unidentified")
    assert of_a_script(f"{was}/js/bundle.js", ["*/表*/*", "*/機能/*", "*/乗換-?.0.zip!/*"]) == ("unconfirmed", "scanned-differently")
    assert of_a_script(f"{garbled(was, 'cp932')}/js/bundle.js".replace("\\", "/"), ["*/表*/*", "*/機能/*", "*/乗換-?.0.zip!/*"]) == (
        "unconfirmed", "scanned-differently")


@pytest.mark.parametrize("was, now", [("中文.js", "__.js"), ("__.js", "中文.js"), ("中文.js", garbled("中文.js", "gbk")), (garbled("中文.js", "gbk"), "中文.js")])
def test_a_file_that_is_elsewhere_and_called_otherwise_may_be_the_one_that_is_gone(was, now):
    assert of_a_script(f"js/{was}", unmatched_scripts=[f"release!/目录/{now}"])[0] == ("unconfirmed" if "__.js" in (was, now) else told_of_a_moved_one())


@pytest.mark.parametrize("was, now, status", [
    ("中文.js", "__.js", "unconfirmed"), ("中文.js", "??.js", "unconfirmed"), ("__.js", "中文.js", "unconfirmed"),
    ("中文-1.0.js", "__-1.0.js", "unconfirmed"), ("中文.js", "___.js", "fixed"), ("中文.js", "文中.js", "fixed"), ("a_b.js", "中文.js", "fixed"),
    (garbled("中文.js", "gbk"), "__.js", "unconfirmed"), ("__.js", garbled("中文.js", "gbk"), "unconfirmed"), (garbled("中文.js", "gbk"), "_.js", "fixed")])
def test_that_a_file_has_its_name_where_it_was_says_nothing_of_one_elsewhere(was, now, status):
    old = result(["npm:jquery@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:jquery@1.0.0"])])
    new = result(["npm:jquery@2.0.0"]) | {"unmatched_scripts": [f"release!/目录/{now}"]}
    for scan in (old, new):
        scan["components"][0]["locations"] = [f"release!/js/{was}"]
    (found,) = compare_results(old, new)["findings"]
    assert found["status"] == status


def told_of_a_moved_one():
    """What is said where both scans have the right name."""
    return of_a_script("js/中文.js", unmatched_scripts=["release!/目录/中文.js"])[0]


def test_two_earlier_names_do_not_become_one():
    """What each held is known by its place: of two at one place, only the later would be left."""
    places = [f"release!/{garbled('项目资料', encoding)}/all.min.js" for encoding in ("gbk", "utf-8")]
    said = {of_a_script("js/jquery.js", before={"packed_scripts": dict(held), "bundled_scripts": places}.items(), packed_scripts={"release!/项目资料/all.min.js": "aa"},
                        bundled_scripts=["release!/项目资料/all.min.js"])
            for pairs in (list(zip(places, ("aa", "bb"))), list(zip(places, ("bb", "aa")))) for held in (pairs, pairs[::-1])}
    assert said == {("fixed", "component-removed")}


def test_the_work_grows_with_the_names_only():
    raws = [(f"测试资料/第{n}号文档.txt".encode("gbk"), 0, b"") for n in range(20000)]
    assert zip_names.read(raws)[1] == 20000


def test_two_names_that_are_right_do_not_become_one():
    """The byte of ß in code page 437 is that of á in another: that says nothing where both are names as they are."""
    old, new = result(["npm:jquery@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:jquery@1.0.0"])]), result(["npm:jquery@2.0.0"])
    for scan, at, unmatched in ((old, "á/bundle.js", "ß/bundle.js"), (new, "lib/jquery.js", "á/bundle.js")):
        scan["components"][0]["locations"], scan["unmatched_scripts"] = [f"release!/{at}"], [f"release!/{unmatched}"]
        scan["tool"]["version"] = "1.23.0"
    (found,) = compare_results(old, new)["findings"]
    assert (found["status"], found["reason"]) == ("unconfirmed", "file-unidentified")


@pytest.mark.parametrize("was, pattern", [
    ("目录/bundle.js", "*/????/*"), ("目录/bundle.js", "*/__/*"), ("目录/bundle.js", "*/[─x]┐┬╝/*"), ("ò//bundle.js", "*/表*/*"),
    ("開発部/bundle.js", "*/èJö¡òö/*"), ("開発部/bundle.js", "release!/èJö¡òö"), ("表示/bundle.js", "*/ò/*"), ("ò/Äª/bundle.js", "*/表示/*"),
    ("__/bundle.js", "*/目录/*"), ("__/bundle.js", "*/─┐┬╝/*"), ("目录.zip!/a/bundle.js", "*─┐┬╝.zip"), ("目录/bundle.js", "*/[!a-z]*/bundle.js"),
    ("Å/A/bundle.js", "*QA/*"), ("Å/A/bundle.js", "*/ñQA/*"), ("表/bundle.js", "*/ò//*"), ("表/bundle.js", "*/ò/?bundle.js"),
    ("ò/ò/ò/ò/A/bundle.js", "*/表表表表A/*"), ("表表表表A/bundle.js", "*/ò/ò/ò/ò/A"), ("û┌_/bundle.js", "*/─┐┬╝/bundle.js"), ("û┌_/bundle.js", "*/目录/*"),
        ("?b?/bundle.js", "*/ñQb╟▌/*"), ("?b?/bundle.js", "*/b*/*"), ("âªQ?Qäå/bundle.js", "*/[úx]KQ?Q╟▌/*")])
def test_what_was_left_out_by_any_name_that_it_may_have_had(was, pattern):
    assert of_a_script(was, [pattern]) == ("unconfirmed", "scanned-differently")


@pytest.mark.parametrize("was, pattern", [
    ("café/bundle.js", "*/[0-9]*/bundle.js"), ("目录/bundle.js", "*/?/*"), ("目录/bundle.js", "*/目/*"), ("目录/lib/bundle.js", "*/────/*"),
    ("目录/bundle.js", "*/─┐┬/*"), ("a_b/bundle.js", "*/中文/*"), ("lib/bundle.js", "*/???/other.js"), ("表示/bundle.js", "*/ª"), ("表示/bundle.js", "*/ò/other.js"),
    ("my_app/bundle.js", "*/a/*"), ("my_app/bundle.js", "*/app/*"), ("my_app/bundle.js", "*/[0-9]*/bundle.js"), ("__tests__/bundle.js", "*/tests/*"),
    (f"{'ò/' * 8}A/bundle.js", "*/表表A/other.js"), ("╓╨╬─/bundle.js", "*/文档/*")])
def test_what_no_name_of_it_is_among_was_not_left_out(was, pattern):
    assert of_a_script(was, [pattern]) == ("fixed", "component-removed")


def test_a_folder_on_the_disk_has_the_name_it_has():
    old, new = result(["npm:jquery@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:jquery@1.0.0"])], exclude=["*/????/*"]), result([], exclude=["*/????/*"])
    for scan in (old, new):
        scan["inputs"] = [{"name": "release", "type": "directory"}]
    old["components"][0]["locations"] = ["release/目录/bundle.js"]
    assert compare_results(old, new)["findings"][0]["status"] == "fixed"
    new["inputs"] = [{"name": "release", "type": "file"}]           # it has become an archive, which may have another name for it
    assert compare_results(old, new)["findings"][0]["reason"] == "scanned-differently"


@pytest.mark.parametrize("was, now", [("app-1.0-ò/Äª", "app-2.0-表示"), ("app-1.0-表示", "app-2.0-ò/Äª"), ("app-1.0-表示", "app-2.0-表示"),
                                      ("ò/Äª-1.0", "表示-2.0"), ("表-1.0", "ò/-2.0"), ("ò/Äª", "__"), ("__", "ò/Äª"), ("ò/Äª", garbled("表示", "utf-8"))])
def test_a_version_before_or_after_the_byte_of_a_backslash(was, now):
    assert of_a_script(f"{was}/bundle.js", unmatched_scripts=[f"release!/{now}/bundle.js"]) == ("unconfirmed", "file-unidentified")


@pytest.mark.parametrize("was, now", [("─┐┬╝", "û┌_"), ("û┌_", "─┐┬╝"), ("a-─┐┬╝-1.0", "a-û┌_-2.0"), ("Å/A", "ñQA"), ("ñQA", "Å/A"),
                                      ("ò/ò/ò/ò/A", "表表表表A"), ("表表表表A", "ò/ò/ò/ò/A"),
                                      ("??", "__"), ("b____", "b??_?"), ("????", "__")])
def test_two_names_of_which_neither_is_whole_may_be_one(was, now):
    assert of_a_script(f"{was}/bundle.js", unmatched_scripts=[f"release!/{now}/bundle.js"]) == ("unconfirmed", "file-unidentified")
    assert of_a_script(f"{was}/bundle.js", unmatched_scripts=[f"release!/b-{now}/bundle.js"]) == ("fixed", "component-removed")


@pytest.mark.parametrize("gone, misread, stays", [("café-1.0", "cafΘ-2.0", "café-2.0"), ("目录-1.0", "─┐┬╝-2.0", "目录-2.0")])
def test_what_is_told_by_the_names_as_they_are_stays_told(gone, misread, stays):
    """A name that is read as another one takes that from the folder that had it in another version."""
    assert of_a_script(f"{gone}/bundle.js", made_by="1.23.0", before={"unmatched_scripts": [f"release!/{misread}/other.js"]}.items(),
                       unmatched_scripts=[f"release!/{stays}/bundle.js"]) == ("unconfirmed", "file-unidentified")


@pytest.mark.parametrize("was, pattern", [
    (garbled("〜", "cp932"), "*/〜/*"),                 # Python writes the wave dash so, and reads another one for it
    ("(_)", "*/(表)/*"), ("_ 1", "*/表 1/*"), ("[_]", "*表]/*"),
    (garbled("目录", "gbk") + "A", "*/目录[A-**-Z]/*")])      # in a set two stars are not one
def test_what_was_left_out_is_told_for_these_as_well(was, pattern):
    assert of_a_script(f"{was}/bundle.js", [pattern]) == ("unconfirmed", "scanned-differently")


@pytest.mark.parametrize("was, pattern", [("my_app", "*/myXapp/*"), ("a_(1)", "*/aX(1)/*"), ("目录~", "*/目录[A-**-Z]/*")])
def test_an_underscore_within_a_word_and_a_set_are_as_they_are(was, pattern):
    assert of_a_script(f"{was}/bundle.js", [pattern]) == ("fixed", "component-removed")


@pytest.mark.parametrize("checked, told", [(False, ("unconfirmed", "not-checked")), (True, ("no-longer-reported", "same-version"))])
def test_a_file_is_not_what_was_delivered_itself_for_a_folder_that_is_taken_for_another(checked, told):
    """What was delivered itself is no component, by its name and its place, and the place may be a guess."""
    def scan(version, at, **more):
        found = result([f"npm:a@{version}"], **more)
        found["tool"]["version"] = "1.23.0"
        found["components"][0] |= {"purl": f"pkg:maven/org.example/a@{version}", "ecosystem": "maven", "name": "org.example:a",
                                   "locations": [f"release!/{at}/a-{version}.jar"], "vulnerabilities_checked": checked}
        return found
    old = scan("1.0", "lib", findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0"])])
    old["components"][0]["vulnerabilities_checked"] = True
    old["vulnerabilities"]["CVE-2026-1"]["affects"] = {"pkg:maven/org.example/a@1.0": {"fixed": []}}
    old["applications"] = [{"name": "org.example:a", "version": "0.9", "why_no_component": "first-party",
                            "locations": [f"release!/{garbled('目录', 'gbk')}/a-0.9.jar"]}]
    (finding,) = compare_results(old, scan("1.0", "目录"))["findings"]
    assert (finding["status"], finding["reason"]) == told and finding["new_versions"] == ["1.0"]


def test_a_scan_that_has_a_folder_by_two_names_may_have_the_file_in_either():
    wrong = garbled("目录", "gbk")
    for now in (["目录/other.js", f"{wrong}/more.js"], [f"{wrong}/other.js", "目录/more.js"]):
        assert of_a_script("目录/bundle.js", unmatched_scripts=[f"release!/{at}" for at in now]) == ("unconfirmed", "file-unidentified")


def test_a_folder_that_may_be_there_counts_whichever_of_them_is_taken_for_the_top():
    found = of_a_script("ò/Äª-1.0/js/bundle.js", before={"unmatched_scripts": ["release!/lib/js/a.js", "release!/中文资料.zip!/js/js/a.js"]},
                        unmatched_scripts=["release!/表示-1.0/js/bundle.js"], components=[])
    assert found == ("unconfirmed", "file-unidentified")


@pytest.mark.parametrize("pattern", ["release!/中文/docs", "release!/╓╨╬─/js/bundle.js"])
def test_what_was_to_be_left_out_is_no_place_that_a_scan_has(pattern):
    old, new = (result(["npm:jquery@1.0.0"], exclude=[pattern]) for _ in range(2))
    for scan, folder in ((old, "╓╨╬─"), (new, "中文")):
        scan["components"][0]["locations"] = [f"release!/{folder}/js/bundle.js"]
    _, restored, unsure = same_places.with_names_as_in(new, old)
    assert restored["components"][0]["locations"] == ["release!/中文/js/bundle.js"] and not unsure
    assert restored["options"]["exclude"] == [pattern]
