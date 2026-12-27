"""Two deliveries unpacked to directories of one name, with the same packages: what one holds is no evidence for the scan of
the other."""
import csv
import json
import os
import re
import shutil
import time
import types
from collections import Counter
from pathlib import Path

import pytest

from binwitness import basis, cli, evidence, scanned_files
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from helpers import ScriptedTransport, without_links
from test_cli import npm_scan, offline

GLOB, FINDING = "pkg:npm/globber@1.0.0", "GHSA-glob-0001"
USES = "import { glob } from 'globber'\n\nexport const find = (p) => glob(p)\n"
USES_NOT = "export const find = (p) => [p]\n\nexport const none = []\n"
ABSENT = {"absent": "globber", "in": "app/src"}
LINE = {"file": "app/src/find.js", "line": 3, "text": "export const none = []"}
FIND = {"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}


def fill(app, code):
    (app / "src").mkdir(parents=True, exist_ok=True)
    (app / "package.json").write_text(json.dumps({"dependencies": {"globber": "1.0.0"}}), "utf-8")
    (app / "src" / "find.js").write_text(code, "utf-8")
    (app / "src" / "other.js").write_text("export const other = 1\n", "utf-8")


@pytest.fixture
def deliveries(tmp_path):
    """``first/app`` was scanned and uses the package; ``second/app`` differs in that file alone and does not."""
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    arguments = npm_scan(first, {FINDING: ("HIGH", ["globber"])}, {"globber": False})
    fill(first / "app", USES)
    shutil.copytree(first / "app", second / "app")
    fill(second / "app", USES_NOT)
    assert cli.main(arguments) == 0
    return tmp_path


def serve(deliveries, *roots, access="none"):
    net = Net(cache_dir=deliveries / "served", transport=ScriptedTransport({}), offline=True)
    service = Service(Config(results=deliveries / "results", lookup="local", db_dir=deliveries / "first/db", roots=roots, code_access=access), net=net)
    return service, service.open_result(str(deliveries / "first/out"))["scan_id"]


def record(served, cited, verdict="no"):
    service, scan_id = served
    return service.record_review(scan_id, FINDING, GLOB, "call", verdict, "why", [cited])["review"]


@pytest.mark.parametrize("cited", [ABSENT, {"absent": "globber"}, LINE], ids=["a part", "the whole", "a line"])
def test_another_delivery_of_the_same_name_is_not_what_was_scanned(deliveries, cited):
    for root in (deliveries / "second", deliveries / "second/app"):
        with pytest.raises(Refused, match="not as it was scanned"):
            record(serve(deliveries, root), cited)
    assert not (deliveries / "first/out/reviews.json").exists()


@pytest.mark.parametrize("cited", [{"absent": "globber", "in": "{second}/src"}, {**LINE, "file": "{second}/src/find.js"}],
                         ids=["a directory", "a file"])
def test_nor_is_it_by_its_full_path(deliveries, cited):
    cited = {key: value.format(second=deliveries / "second/app") if isinstance(value, str) and "{second}" in value else value
             for key, value in cited.items()}
    with pytest.raises(Refused, match="not as it was scanned"):
        record(serve(deliveries, deliveries), cited)


@pytest.mark.parametrize("cited", [ABSENT, LINE], ids=["a name", "a line"])
def test_a_delivery_put_in_the_place_of_the_one_scanned_is_another(deliveries, cited):
    shutil.rmtree(deliveries / "first/app/src")
    shutil.copytree(deliveries / "second/app/src", deliveries / "first/app/src")
    with pytest.raises(Refused, match="not as it was scanned"):
        record(serve(deliveries, deliveries / "first"), cited)


def test_a_review_is_not_compared_with_another_delivery(deliveries):
    used = {"file": "app/src/find.js", "line": 3, "text": "export const find = (p) => glob(p)"}
    record(serve(deliveries, deliveries / "first"), used, "yes")
    record(serve(deliveries, deliveries / "first"), {**used, "file": "app/src/other.js", "line": 1, "text": "export const other = 1"}, "yes")

    def told(*roots):
        service, scan_id = serve(deliveries, *roots)
        return [review["evidence_now"] for review in service.list_reviews(scan_id)["reviews"]]
    assert told(deliveries / "first") == ["unchanged", "unchanged"]
    assert "changed" not in told(deliveries / "second")
    assert told(deliveries / "second")[-1] == "not_checkable" or told(deliveries / "second")[0] == "not_checkable"


def test_the_delivery_that_was_scanned_may_lie_elsewhere_now(deliveries):
    (deliveries / "moved").mkdir()
    (deliveries / "first/app").rename(deliveries / "moved/app")
    served = serve(deliveries, deliveries / "moved")
    assert record(served, {"absent": "bundler"})["evidence"][0]["in"] == "app"
    assert record(served, {"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}, "yes")
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(served, ABSENT)


# ---- what is on record, and what is not -------------------------------------------------------------------

INSTALLED = {"file": "app/node_modules/other/index.js", "line": 1, "text": "module.exports = 'other'"}


def install(app, text="module.exports = 'other'\n"):
    (app / "node_modules" / "other").mkdir(parents=True, exist_ok=True)
    (app / "node_modules" / "other" / "index.js").write_text(text, "utf-8")


def edit(deliveries, **changed):
    """The result as if another scan, or another version, had written it."""
    path = deliveries / "first/out/binwitness.json"
    result = json.loads(path.read_text("utf-8"))
    for key, value in changed.items():
        result.pop(key) if value is None else result.update({key: value})
    path.write_text(json.dumps(result), "utf-8")


def states(deliveries, *roots):
    service, scan_id = serve(deliveries, *roots)
    return [review["evidence_now"] for review in service.list_reviews(scan_id)["reviews"]]


def test_neither_names_nor_paths_are_in_what_is_kept(deliveries):
    kept = (deliveries / "first/out/project-files.json").read_text("utf-8")
    assert not any(word in kept for word in ("find", "src", "app", "first", ".js", "globber"))
    result = (deliveries / "first/out/binwitness.json").read_text("utf-8")
    assert "find.js" not in result and str(deliveries) not in result


def test_two_scans_of_one_directory_have_no_digest_in_common(deliveries):
    kept = deliveries / "first/out/project-files.json"
    digests = []
    for _ in range(2):
        scan(deliveries)
        held = json.loads(kept.read_text("utf-8"))["directories"][0]["files"]
        digests.append({*held, *held.values()})
    assert len(digests[0]) == 8 and not digests[0] & digests[1]


def as_written(deliveries, **changed):
    """What was kept as if a scan by another version had left it: whole, only with something else in it."""
    path = deliveries / "first/out/project-files.json"
    held = {**json.loads(path.read_text("utf-8")), **changed}
    held.pop("sum")
    text = json.dumps(held, separators=(",", ":"))[:-1]
    path.write_text(f'{text},"sum":"{scanned_files._sum(text, held["scan"])}"}}', "utf-8")
    return held


@pytest.mark.parametrize("lose", ["gone", "cut short", "of another scan", "of an older version", "by other rules", "for more directories",
                                  "a file fewer", "another number"])
def test_without_its_record_nothing_is_confirmed(deliveries, lose):
    kept = deliveries / "first/out/project-files.json"
    if lose == "gone":
        kept.unlink()
    elif lose == "cut short":
        kept.write_text(kept.read_text("utf-8")[:-40], "utf-8")
    elif lose == "of another scan":
        edit(deliveries, identity="0" * 32)
    elif lose == "of an older version":
        edit(deliveries, identity=None)
    elif lose == "by other rules":
        as_written(deliveries, rules="0" * 16)
    elif lose == "for more directories":
        as_written(deliveries, directories=json.loads(kept.read_text("utf-8"))["directories"] * 2)
    else:       # it is read all the same, and says less than the scan had
        held = kept.read_text("utf-8")
        less = re.sub(r'"files":\{"\w+":"\w+",', '"files":{', held) if lose == "a file fewer" else held.replace('"own":4', '"own":3')
        assert less != held and json.loads(less)
        kept.write_text(less, "utf-8")
    review = record(serve(deliveries, deliveries / "first"), {"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}, "yes")
    assert review["evidence"][0]["unconfirmed"] is True and "not those of another directory" in review["caution"]
    review = record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    assert review["evidence"][0]["unconfirmed"] is True and "not those of another directory" in review["caution"]
    assert states(deliveries, deliveries / "first") == ["not_checkable"] * 2
    # What is seen to be another is still so: the pair has to come back.
    (deliveries / "first/app/src/find.js").write_text("import { bundler } from 'bundler'\n", "utf-8")
    assert states(deliveries, deliveries / "first") == ["changed"] * 2


def test_what_was_not_confirmed_then_is_not_confirmed_by_a_later_scan(deliveries):
    kept = deliveries / "first/out/project-files.json"
    text = kept.read_text("utf-8")
    kept.unlink()
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    record(serve(deliveries, deliveries / "first"), {"file": "app/src/other.js", "line": 1, "text": "export const other = 1"}, "yes")
    kept.write_text(text, "utf-8")
    assert states(deliveries, deliveries / "first") == ["not_checkable"] * 2


def test_a_file_of_another_package_is_cited_from_the_directory_that_was_scanned(deliveries):
    install(deliveries / "first/app")
    install(deliveries / "second/app")
    review = record(serve(deliveries, deliveries / "first"), INSTALLED, "yes")
    assert review["evidence"][0]["unconfirmed"] is True and "another package" in review["caution"]
    with pytest.raises(Refused, match="not as it was scanned"):
        record(serve(deliveries, deliveries / "second"), INSTALLED)


@pytest.mark.parametrize("cited", [{"file": "app/src/later.js", "line": 1, "text": "export const later = 1"},
                                   {"absent": "unused", "in": "app/later"}], ids=["a file", "a directory"])
def test_what_came_after_the_scan_is_no_evidence(deliveries, cited):
    for folder in ("src", "later"):
        (deliveries / "first/app" / folder).mkdir(exist_ok=True)
        (deliveries / "first/app" / folder / "later.js").write_text("export const later = 1\n", "utf-8")
    with pytest.raises(Refused, match="not in what the scan read: scan again"):
        record(serve(deliveries, deliveries / "first"), cited)


@pytest.mark.parametrize("cited", [{"file": "app/src/part/one.js", "line": 1, "text": "export const one = 1"},
                                   {"absent": "unused", "in": "app/src/part"}], ids=["a file", "a directory"])
def test_what_the_next_scan_did_not_find_is_gone_though_it_is_put_back(deliveries, cited):
    part = deliveries / "first/app/src/part"
    part.mkdir()
    (part / "one.js").write_text("export const one = 1\n", "utf-8")
    scan(deliveries)
    record(serve(deliveries, deliveries / "first"), cited, "yes")
    assert states(deliveries, deliveries / "first") == ["unchanged"]
    part.rename(deliveries / "part")
    scan(deliveries)
    (deliveries / "part").rename(part)
    assert states(deliveries, deliveries / "first") == ["changed"]


def test_what_a_build_left_since_does_not_make_it_another_directory(deliveries):
    app = deliveries / "first/app"
    for folder in ("dist", ".git", "node_modules/later"):
        (app / folder).mkdir(parents=True)
        (app / folder / "index.js").write_text("const built = 1\n", "utf-8")
    assert "unconfirmed" not in record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})["evidence"][0]
    (app / "dist/index.js").write_text("const bundler = 1\n", "utf-8")
    # It may as well be a file that the scan could not read.
    with pytest.raises(Refused, match="occurs in 1 file.* The scan did not read that file: scan again"):
        record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler", "in": "app/src"})


@pytest.mark.parametrize("change", ["one letter", "gone", "added to"])
def test_one_file_makes_the_difference(deliveries, change):
    other = deliveries / "second/app/src"
    (other / "find.js").write_text(USES, "utf-8")
    record(serve(deliveries, deliveries / "second"), {"absent": "bundler"})        # of two that are the same, either will do
    if change == "one letter":
        (other / "other.js").write_text("export const other = 2\n", "utf-8")
    elif change == "gone":
        (other / "other.js").unlink()
    else:
        (other / "other.js").write_text("export const other = 1\n\n", "utf-8")
    with pytest.raises(Refused, match="1 of the files of app is not what the scan read, or gone"):
        record(serve(deliveries, deliveries / "second"), {"absent": "bundler"})
    # The rest of it is as it was scanned.
    record(serve(deliveries, deliveries / "second"), {"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}, "yes")


@pytest.mark.parametrize("order", [("first", "second"), ("second", "first")])
def test_of_two_under_the_roots_the_one_that_was_scanned_is_read(deliveries, order):
    served = serve(deliveries, *(deliveries / name for name in order))
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(served, ABSENT)
    assert record(served, {"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}, "yes")
    assert "unconfirmed" not in record(served, {"absent": "bundler"})["evidence"][0]


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_link_leads_to_the_directory_that_was_scanned(deliveries):
    (deliveries / "links").mkdir()
    (deliveries / "links/app").symlink_to(deliveries / "first/app")
    served = serve(deliveries, deliveries)
    for app in ("links/app", "first/app"):
        assert "unconfirmed" not in record(served, {"absent": "bundler", "in": str(deliveries / app)})["evidence"][0]
    (deliveries / "links/app").unlink()
    (deliveries / "links/app").symlink_to(deliveries / "second/app")
    with pytest.raises(Refused, match="not as it was scanned"):
        record(served, {"absent": "bundler", "in": str(deliveries / "links/app")})


@pytest.mark.parametrize("access, asked, says", [
    ("full", None, "the directory second/app under --root number 1"), ("library", None, "the directory under --root number 1"),
    ("full", "library", "the directory under --root number 1"), ("full", "none", "the directory under --root number 1")])
def test_a_refusal_says_which_directory_and_no_full_path(deliveries, access, asked, says):
    service, scan_id = serve(deliveries, deliveries, access=access)
    for cited in ({"absent": "globber", "in": str(deliveries / "second/app")}, {**LINE, "file": str(deliveries / "second/app/src/find.js")}):
        with pytest.raises(Refused) as refused:
            service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", [cited], asked)
        assert says in str(refused.value) and str(deliveries) not in str(refused.value)
    with pytest.raises(Refused) as refused:
        service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", [{"absent": "globber", "in": str(deliveries / "second/app")}], asked)
    assert ("app/src/find.js" in str(refused.value)) == (access == "full" and asked is None)


def test_an_answer_that_no_longer_holds_comes_back_without_a_record_too(deliveries):
    """A result of a version that kept none: what is seen to have changed has to be judged again."""
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    edit(deliveries, identity="0" * 32)
    (deliveries / "first/app/src/other.js").write_text("export { bundler } from 'bundler'\n", "utf-8")
    service, scan_id = serve(deliveries, deliveries / "first")
    assert [finding["evidence_changed_for"] for entry in service.review_queue(scan_id)["queue"] for finding in entry["findings"]] == [["call"]]


# ---- a search that is not of all that was scanned ----------------------------------------------------------

def scan(deliveries, *apps):
    first = deliveries / "first"
    assert cli.main(["scan", *map(str, apps or [first / "app"]), *offline(first, "")[2:], "-o", str(first / "out")]) == 0


def test_a_new_file_does_not_stand_in_for_source_that_was_not_there(deliveries):
    app = deliveries / "first/app"
    shutil.rmtree(app / "src")
    scan(deliveries)
    (app / "empty.js").write_text("", "utf-8")
    with pytest.raises(Refused, match=r"there is no source file \(.*\) in app that the scan read"):
        record(serve(deliveries, deliveries / "first"), {"absent": "globber"})


@pytest.mark.parametrize("marker, text", [("binwitness.json", "{}"), ("pyvenv.cfg", ""), ("pyvenv.cfg", "home = /usr/bin\n")])
@pytest.mark.parametrize("is_scanned_with_it", [False, True])
def test_what_makes_a_search_pass_by_a_folder_does_not_hide_it(deliveries, marker, text, is_scanned_with_it):
    (deliveries / "first/app/index.js").write_text("export const one = 1\n", "utf-8")
    source = deliveries / "first/app/src"
    if not is_scanned_with_it:
        scan(deliveries)
    (source / marker).write_text(text, "utf-8")
    (source / "job.json").write_text('{"task": "bundler"}', "utf-8")
    if is_scanned_with_it:
        scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    if text.startswith("home"):     # a Python environment: said to be left out if the scan had it, and otherwise files are gone
        if is_scanned_with_it:
            assert record(served, {"absent": "globber"})["evidence"][0]["left_out"]["dependency folders"] == 1
        else:
            with pytest.raises(Refused, match="2 of the files of app are not what the scan read, or gone"):
                record(served, {"absent": "globber"})
        return
    for name in ("globber", "bundler"):
        with pytest.raises(Refused, match=f"{name} occurs in 1 file of app"):
            record(served, {"absent": name})


@pytest.mark.parametrize("turned", [False, True])
def test_two_copies_in_one_review_are_both_searched(deliveries, turned):
    shutil.rmtree(deliveries / "second/app")
    shutil.copytree(deliveries / "first/app", deliveries / "second/app")
    (deliveries / "second/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    cited = [{"absent": "unused", "in": str(deliveries / "first/app/src")}, {"absent": "bundler", "in": str(deliveries / "second/app/src")}]
    service, scan_id = serve(deliveries, deliveries)
    with pytest.raises(Refused, match="bundler occurs in 1 file"):
        service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", cited[::-1] if turned else cited)


def test_a_name_that_was_not_asked_for_when_its_file_was_read_is_looked_for_all_the_same(deliveries):
    service, scan_id = serve(deliveries, deliveries / "first")
    with pytest.raises(Refused, match="globber occurs in 1 file"):
        service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", [FIND, {"absent": "globber"}])


def test_a_directory_with_a_file_less_is_not_one_to_cite_a_package_from(deliveries):
    install(deliveries / "first/app")
    (deliveries / "first/app/src/other.js").unlink()
    with pytest.raises(Refused, match="1 of the files of app is not what the scan read, or gone"):
        record(serve(deliveries, deliveries / "first"), INSTALLED, "yes")


def test_the_files_that_differ_are_named_only_to_who_may_see_them(deliveries):
    install(deliveries / "second/app")
    for access, is_named in (("full", True), ("library", False)):
        service, scan_id = serve(deliveries, deliveries / "second", access="full")
        with pytest.raises(Refused, match="not as it was scanned") as refused:
            service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", [INSTALLED], access)
        assert ("app/src/find.js" in str(refused.value)) is is_named


def test_a_result_that_lies_in_the_scanned_directory_is_no_part_of_it(deliveries):
    app = deliveries / "first/app"
    out = app / "out"
    arguments = ["scan", str(app), *offline(deliveries / "first", "")[2:], "-o", str(out)]
    for _ in range(2):      # the second finds what the first wrote, and writes over it
        assert cli.main(arguments) == 0
        service, _ = serve(deliveries, deliveries / "first")
        scan_id = service.open_result(str(out))["scan_id"]
        for cited in ([{"absent": "bundler"}], [{"absent": "binwitness"}, {"absent": "bundler", "in": "app/out/.."}]):
            told = service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", cited)["review"]
            assert not any("unconfirmed" in item for item in told["evidence"])
    assert {r["evidence_now"] for r in service.list_reviews(scan_id)["reviews"]} == {"unchanged"}


def test_a_search_of_a_package_that_nothing_was_kept_of_shows_nothing(deliveries):
    install(deliveries / "first/app")
    scan(deliveries)
    with pytest.raises(Refused, match="the scan kept no digests of what is in app/node_modules/other"):
        record(serve(deliveries, deliveries / "first"), {"absent": "globber", "in": "app/node_modules/other"})


def test_a_package_with_a_finding_can_be_searched(deliveries):
    package = deliveries / "first/app/node_modules/globber"
    package.mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": "globber", "version": "1.0.0"}), "utf-8")
    (package / "index.js").write_text("exports.glob = (p) => p\n", "utf-8")
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    assert "unconfirmed" not in record(served, {"absent": "bundler", "in": "app/node_modules/globber"})["evidence"][0]
    assert "unconfirmed" not in record(served, {"file": "app/node_modules/globber/index.js", "line": 1, "text": "exports.glob = (p) => p"},
                                       "yes")["evidence"][0]
    (package / "index.js").write_text("exports.glob = (p) => q\n", "utf-8")
    for cited in ({"absent": "bundler", "in": "app/node_modules/globber"},
                  {"file": "app/node_modules/globber/index.js", "line": 1, "text": "exports.glob = (p) => q"}):
        with pytest.raises(Refused, match="not as it was scanned"):
            record(served, cited)


@pytest.mark.parametrize("hours", [8, -8])
def test_when_a_file_of_a_package_says_it_was_changed_does_not_matter(deliveries, hours):
    """A zip holds local times: unpacked further west, its files are of the future."""
    package = deliveries / "first/app/node_modules/globber"
    package.mkdir(parents=True)
    for name, text in (("package.json", json.dumps({"name": "globber", "version": "1.0.0"})), ("index.js", "exports.glob = (p) => p\n")):
        (package / name).write_text(text, "utf-8")
        os.utime(package / name, (time.time() + hours * 3600,) * 2)
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    for cited, verdict in (({"absent": "bundler", "in": "app/node_modules/globber"}, "no"),
                           ({"file": "app/node_modules/globber/index.js", "line": 1, "text": "exports.glob = (p) => p"}, "yes")):
        told = record(served, cited, verdict)
        assert "unconfirmed" not in told["evidence"][0] and "not those of another directory" not in told.get("caution", "")


def test_a_file_written_just_before_the_scan_is_told_from_one_written_just_after(deliveries):
    written = deliveries / "first/app/index.js"
    for _ in range(12):     # the clock that files get their times from moves on every few milliseconds, at another moment each time
        written.write_text("exports.glob = (p) => p\n", "utf-8")
        recorder = scanned_files.Recorder([deliveries / "first/app"], ["app"])
        assert not recorder._written_meanwhile(written.stat())
        written.write_text("exports.glob = (p) => p\n", "utf-8")
        assert recorder._written_meanwhile(written.stat())


@pytest.mark.parametrize("of_the_scan, of_files", [(1, 1), (1, 16_000_000), (16_000_000, 16_000_000)])
def test_it_is_told_whatever_steps_the_clocks_move_in(deliveries, monkeypatch, of_the_scan, of_files):
    now = [1_800_000_000_000_000_000]

    def written():
        return types.SimpleNamespace(st_ctime_ns=now[0] // of_files * of_files, st_mtime_ns=now[0] // of_files * of_files)

    def pass_by(seconds):
        now[0] += int(seconds * 1e9)
    monkeypatch.setattr(scanned_files, "time", types.SimpleNamespace(
        time_ns=lambda: now[0] // of_the_scan * of_the_scan, monotonic=lambda: now[0] / 1e9, sleep=pass_by))
    for _ in range(40):
        pass_by(0.0013)
        before = written()
        recorder = scanned_files.Recorder([deliveries / "first/app"], ["app"])
        assert (recorder._written_meanwhile(before), recorder._written_meanwhile(written())) == (False, True)


def test_a_file_that_is_of_a_later_time_than_it_is_now_was_not_written_since(deliveries):
    """Its times are of an archive, or of before the clock was put right."""
    recorder = scanned_files.Recorder([deliveries / "first/app"], ["app"])
    later = time.time_ns() + 8 * 3600 * 10 ** 9
    assert not recorder._written_meanwhile(types.SimpleNamespace(st_ctime_ns=later, st_mtime_ns=later))


def test_what_brings_in_a_package_with_a_finding_is_known_again(deliveries, monkeypatch):
    app = deliveries / "first/app"
    (app / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"wrapper": "1.0.0", "other": "1.0.0"}}, "node_modules/other": {"version": "1.0.0"},
        "node_modules/wrapper": {"version": "1.0.0", "dependencies": {"globber": "1.0.0"}}, "node_modules/globber": {"version": "1.0.0"}}}), "utf-8")
    for name in ("wrapper", "other"):
        folder = app / "node_modules" / name
        folder.mkdir(parents=True)
        (folder / "package.json").write_text(json.dumps({"name": name, "version": "1.0.0"}), "utf-8")
        (folder / "index.js").write_text("module.exports = 'other'\n", "utf-8")
    scan(deliveries)
    for name, is_known in (("wrapper", True), ("other", False)):
        told = record(serve(deliveries, deliveries / "first"), {**INSTALLED, "file": f"app/node_modules/{name}/index.js"}, "yes")
        assert ("unconfirmed" not in told["evidence"][0]) is is_known
    # One that was written to while the scan ran: nobody knows which of the two the scan saw.
    real = scanned_files.Recorder.add_packages

    def meanwhile(self, result):
        (app / "node_modules/wrapper/index.js").write_text("module.exports = 'other'\n", "utf-8")
        real(self, result)
    monkeypatch.setattr(scanned_files.Recorder, "add_packages", meanwhile)
    scan(deliveries)
    told = record(serve(deliveries, deliveries / "first"), {**INSTALLED, "file": "app/node_modules/wrapper/index.js"}, "yes")
    assert "unconfirmed" in told["evidence"][0]


@pytest.mark.parametrize("ahead, later", [(5_000_000_000, 0), (0, 5_000_000_000)])
def test_a_clock_that_is_set_while_the_scan_runs_hides_nothing_that_was_written_since(tmp_path, monkeypatch, ahead, later):
    class Clock:
        monotonic, sleep = time.monotonic, time.sleep

        def time_ns(self):
            return time.time_ns() + self.ahead
    clock = Clock()
    clock.ahead = ahead
    monkeypatch.setattr(scanned_files, "time", clock)
    (tmp_path / "before.js").write_text("before", "utf-8")
    # On Windows the clocks go in steps of 16 ms, and how far they were set back is known no better than that.
    written = (tmp_path / "before.js").stat().st_mtime_ns
    while time.time_ns() - written < 5 * scanned_files.CLOCK_STEP:
        time.sleep(0.005)
    recorder = scanned_files.Recorder([tmp_path], ["app"])
    clock.ahead = later
    (tmp_path / "since.js").write_text("since", "utf-8")
    assert [recorder._written_meanwhile((tmp_path / name).stat()) for name in ("before.js", "since.js")] == [False, True]


def test_a_file_too_large_to_read_is_counted_and_does_not_end_the_search(deliveries):
    with (deliveries / "first/app/src/large.js").open("wb") as handle:
        handle.truncate(scanned_files.FILE_MAX_BYTES + 1)
    scan(deliveries)
    answer = record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})["evidence"][0]
    assert answer["files_not_read"] == 1 and "unconfirmed" not in answer


def test_a_file_that_was_binary_cannot_be_cited(deliveries):
    (deliveries / "first/app/src/data.txt").write_bytes(b"one line\n\0")
    scan(deliveries)
    with pytest.raises(Refused, match="was a binary file when it was scanned"):
        record(serve(deliveries, deliveries / "first"), {"file": "app/src/data.txt", "line": 1, "text": "one line"}, "yes")


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="nothing is closed to this user")
def test_a_file_that_cannot_be_read_is_told_and_not_taken_for_another(deliveries):
    closed = deliveries / "first/app/src/other.js"
    served = serve(deliveries, deliveries / "first")
    line = {"file": "app/src/other.js", "line": 1, "text": "export const other = 1"}
    record(served, {"absent": "bundler"})
    record(served, line, "yes")
    closed.chmod(0)
    for anew in (False, True):
        if anew:
            scan(deliveries)
            served = serve(deliveries, deliveries / "first")
        with pytest.raises(Refused, match="1 file of app cannot be read, and the name may be in there"):
            record(served, {"absent": "bundler"})
        with pytest.raises(Refused, match="app/src/other.js cannot be read"):
            record(served, line)
        told = listed(deliveries, deliveries / "first")["reviews"]
        assert [r["evidence_now"] for r in told] == ["not_checkable"] * 2 and all("cannot be read" in r["evidence_now_because"] for r in told)
    closed.chmod(0o600)
    for cited in ({"absent": "bundler"}, {"file": "app/src/other.js", "line": 1, "text": "export const other = 1"}):
        with pytest.raises(Refused, match="is not what the scan read|the scan could not read app/src/other.js"):
            record(served, cited)


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="nothing is closed to this user")
def test_a_folder_that_shows_its_names_alone_is_closed(deliveries):
    folder = deliveries / "first/app/src/folder"
    (folder / "deeper").mkdir(parents=True)
    (folder / "deeper/hidden.js").write_text("import 'bundler'\n", "utf-8")
    try:
        for anew in (False, True):
            folder.chmod(0o700 if anew else 0o400)
            if anew:
                scan(deliveries)
                folder.chmod(0o400)
            else:
                scan(deliveries)
            with pytest.raises(Refused, match="cannot be read, and the name may be in there"):
                record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    finally:
        folder.chmod(0o700)


@pytest.mark.parametrize("path", ["node_modules/globber/index.js"])
def test_a_file_of_a_package_written_to_while_the_record_is_written_is_not_known(deliveries, monkeypatch, path):
    package = deliveries / "first/app/node_modules/globber"
    package.mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": "globber", "version": "1.0.0"}), "utf-8")
    (package / "index.js").write_text(USES_NOT, "utf-8")
    line = {**LINE, "file": f"app/{path}"}
    scan(deliveries)
    assert "unconfirmed" not in record(serve(deliveries, deliveries / "first"), line)["evidence"][0]
    write = scanned_files.Recorder.write

    def meanwhile(self, directory, result):
        (package / "index.js").write_text(USES, "utf-8")
        write(self, directory, result)
    monkeypatch.setattr(scanned_files.Recorder, "write", meanwhile)
    scan(deliveries)
    (package / "index.js").write_text(USES_NOT, "utf-8")
    assert record(serve(deliveries, deliveries / "first"), line)["evidence"][0]["unconfirmed"] is True


def test_a_scan_of_no_directory_leaves_no_record(deliveries):
    kept = deliveries / "first/out/project-files.json"
    assert kept.exists()
    scan(deliveries, deliveries / "first/app/package-lock.json")
    assert not kept.exists()


def test_a_file_written_to_while_the_scan_runs_is_not_known(deliveries, monkeypatch):
    written = deliveries / "first/app/src/other.js"
    real = scanned_files.Recorder.add_packages

    def meanwhile(self, result):
        real(self, result)
        written.write_text("export const other = 2\n", "utf-8")
    monkeypatch.setattr(scanned_files.Recorder, "add_packages", meanwhile)
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    for cited in ({"absent": "bundler"}, {"file": "app/src/other.js", "line": 1, "text": "export const other = 2"}):
        with pytest.raises(Refused, match="is not what the scan read|written to meanwhile: scan again"):
            record(served, cited)
    record(served, FIND, "yes")
    # The others are as they were scanned, so it is that directory.
    install(deliveries / "first/app")
    assert record(served, INSTALLED, "yes")["evidence"][0]["unconfirmed"] is True


@pytest.mark.parametrize("cited, change", [
    ({"absent": "bundler"}, ("find.js", USES + "import 'bundler'\n")), ({"absent": "bundler"}, ("later.js", "import 'bundler'\n")),
    ({"absent": "bundler"}, ("other.js", None)), ({"file": "app/src/other.js", "line": 1, "text": "export const other = 1"}, ("other.js",
     "export const other = 1\n\n"))], ids=["a name", "a name in a new file", "a file less", "a line"])
def test_what_is_changed_between_the_check_and_the_record_is_not_recorded(deliveries, monkeypatch, cited, change):
    name, text = change
    real = basis.take

    def meanwhile(seen, fields):
        if text is None:
            (deliveries / "first/app/src" / name).unlink()
        else:
            (deliveries / "first/app/src" / name).write_text(text, "utf-8")
        return real(seen, fields)
    monkeypatch.setattr(basis, "take", meanwhile)
    with pytest.raises(Refused, match="was changed while the review was checked"):
        record(serve(deliveries, deliveries / "first"), cited, "yes" if "file" in cited else "no")
    assert not (deliveries / "first/out/reviews.json").exists()


def changed_meanwhile(monkeypatch, change):
    real = basis.take

    def meanwhile(seen, fields):
        change()
        return real(seen, fields)
    monkeypatch.setattr(basis, "take", meanwhile)


def test_a_package_is_not_cited_from_a_directory_that_was_changed_meanwhile(deliveries, monkeypatch):
    install(deliveries / "first/app")
    changed_meanwhile(monkeypatch, lambda: (deliveries / "first/app/src/find.js").write_text(USES_NOT, "utf-8"))
    with pytest.raises(Refused, match="was changed while the review was checked"):
        record(serve(deliveries, deliveries / "first"), INSTALLED, "yes")


@pytest.mark.parametrize("name, text", [("find.js", USES_NOT), ("later.js", "import 'bundler'\n")])
def test_neither_of_two_copies_may_change_meanwhile(deliveries, monkeypatch, name, text):
    shutil.rmtree(deliveries / "second/app")
    shutil.copytree(deliveries / "first/app", deliveries / "second/app")
    cited = [{**FIND, "file": str(deliveries / at / "app/src/find.js")} for at in ("first", "second")]
    if name == "later.js":
        cited = [{"absent": "bundler", "in": str(deliveries / at / "app")} for at in ("first", "second")]
    changed_meanwhile(monkeypatch, lambda: (deliveries / "second/app/src" / name).write_text(text, "utf-8"))
    service, scan_id = serve(deliveries, deliveries)
    with pytest.raises(Refused, match="was changed while the review was checked"):
        service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", cited)


def test_a_copy_that_came_meanwhile_is_searched_too(deliveries, monkeypatch):
    shutil.rmtree(deliveries / "second/app")

    def copied():
        shutil.copytree(deliveries / "first/app", deliveries / "second/app")
        (deliveries / "second/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    changed_meanwhile(monkeypatch, copied)
    with pytest.raises(Refused, match="was changed while the review was checked"):
        record(serve(deliveries, deliveries / "first", deliveries / "second"), {"absent": "bundler"})


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_link_that_was_turned_meanwhile_is_not_followed(deliveries, monkeypatch):
    source = deliveries / "first/app/src"
    (source / "same.js").write_text(USES + "// another\n", "utf-8")
    (source / "alias.js").symlink_to("find.js")
    scan(deliveries)

    def turned():
        (source / "alias.js").unlink()
        (source / "alias.js").symlink_to("same.js")
    changed_meanwhile(monkeypatch, turned)
    with pytest.raises(Refused, match="was changed while the review was checked"):
        record(serve(deliveries, deliveries / "first"), {**FIND, "file": "app/src/alias.js"}, "yes")


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_nor_is_a_link_to_a_directory(deliveries, monkeypatch):
    app = deliveries / "first/app"
    for name in ("one", "two"):
        (app / name).mkdir()
        (app / name / "part.js").write_text("export const part = 1\n", "utf-8")
    (app / "part").symlink_to("one")
    scan(deliveries)

    def turned():
        (app / "part").unlink()
        (app / "part").symlink_to("two")
    changed_meanwhile(monkeypatch, turned)
    with pytest.raises(Refused, match="was changed while the review was checked"):
        record(serve(deliveries, deliveries / "first"), {"absent": "bundler", "in": "app/part"}, "yes")


# ---- several directories, and where they are ----------------------------------------------------------------

@pytest.mark.parametrize("order", [("first", "second"), ("second", "first")])
def test_of_two_copies_what_either_has_counts(deliveries, order):
    shutil.rmtree(deliveries / "second/app")
    shutil.copytree(deliveries / "first/app", deliveries / "second/app")
    (deliveries / "second/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    served = serve(deliveries, *(deliveries / name for name in order))
    with pytest.raises(Refused, match="bundler occurs in 1 file"):
        record(served, {"absent": "bundler"})
    assert "unconfirmed" not in record(served, {"absent": "bundler", "in": str(deliveries / "first/app")})["evidence"][0]


def test_what_lies_beside_a_root_is_not_told_of(deliveries):
    (deliveries / "first/other").mkdir()
    with pytest.raises(Refused, match="not among the files of this scan"):
        record(serve(deliveries, deliveries / "first/other"), {"absent": "bundler"})


def test_two_directories_of_one_name_in_one_scan_are_told_apart(deliveries):
    scan(deliveries, deliveries / "first/app", deliveries / "second/app")
    result = json.loads((deliveries / "first/out/binwitness.json").read_text("utf-8"))
    one, other = [i["name"] for i in result["inputs"]]
    assert one != other
    served = serve(deliveries, deliveries)
    for name, text in ((one, "export const find = (p) => glob(p)"), (other, "export const none = []")):
        assert "unconfirmed" not in record(served, {"file": f"{name}/src/find.js", "line": 3, "text": text}, "yes")["evidence"][0]
    with pytest.raises(Refused, match="globber occurs in 1 file"):
        record(served, {"absent": "globber"})
    assert record(served, {"absent": "globber", "in": f"{other}/src"})["evidence"][0]["in"] == f"{other}/src"
    (deliveries / "second/app/src/find.js").write_text(USES, "utf-8")      # which the other of the two holds as well
    with pytest.raises(Refused, match="not as it was scanned"):
        record(served, {"file": f"{other}/src/find.js", "line": 3, "text": "export const find = (p) => glob(p)"}, "yes")


@pytest.mark.parametrize("started_with", [(), ("first/app",), ("elsewhere/app",)])
def test_how_the_scan_was_opened_makes_no_difference(deliveries, started_with):
    out = deliveries / "first/out"
    result = json.loads((out / "binwitness.json").read_text("utf-8"))
    component = next(c for c in result["components"] if c["purl"] == GLOB)

    def search(root, directory):
        return evidence.Project(result, [deliveries / root], [deliveries / p for p in started_with], directory).absent([{"absent": "bundler"}], component, True)
    (deliveries / "moved").mkdir()
    shutil.copytree(deliveries / "first/app", deliveries / "moved/app")
    for root in ("first", "moved"):
        assert "unconfirmed" not in search(root, out)[0]
    with pytest.raises(evidence.NotAsScanned):
        search("second", out)
    # What the directory of the result says of where the scan began is a place more to look at.
    with pytest.raises(evidence.EvidenceError, match="not among the files of this scan"):
        search(".", out)
    (out / "job.json").write_text(json.dumps({"inputs": [str(deliveries / "first/app")]}), "utf-8")
    assert "unconfirmed" not in search(".", out)[0]
    (out / "job.json").write_text(json.dumps({"inputs": [str(deliveries / "second/app")]}), "utf-8")
    with pytest.raises(evidence.NotAsScanned):
        search(".", out)


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_folder_that_became_a_link_is_compared_with_what_was_there(deliveries):
    app = deliveries / "first/app"
    (app / "clean").mkdir()
    (app / "clean/find.js").write_text(USES_NOT, "utf-8")
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    record(served, {"absent": "bundler", "in": "app/src"})
    (app / "src").rename(app / "source")
    (app / "src").symlink_to("clean")
    for cited in (ABSENT, LINE):
        with pytest.raises(Refused, match="not as it was scanned"):
            record(served, cited)
    assert states(deliveries, deliveries / "first") == ["not_checkable"]


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_file_that_became_a_link_is_compared_with_what_was_there(deliveries):
    source = deliveries / "first/app/src"
    (source / "good.js").write_text(USES_NOT, "utf-8")
    scan(deliveries)
    (source / "find.js").unlink()
    (source / "find.js").symlink_to("good.js")
    with pytest.raises(Refused, match="app/src/find.js is another file"):
        record(serve(deliveries, deliveries / "first"), LINE)


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_what_is_kept_of_a_link_is_the_file_it_leads_to(deliveries):
    (deliveries / "first/app/src/alias.js").symlink_to("find.js")
    for anew in (False, True):
        if anew:
            scan(deliveries)
        cited, = record(serve(deliveries, deliveries / "first"), {**FIND, "file": "app/src/alias.js"}, "yes")["evidence"]
        assert cited == {"file": "app/src/find.js", "line": 1}


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_two_dots_behind_a_link_lead_where_the_link_does(deliveries):
    app = deliveries / "first/app"
    (app / "sub/other").mkdir(parents=True)
    (app / "sub/find.js").write_text(USES_NOT, "utf-8")
    (app / "src/link").symlink_to(app / "sub/other")
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    for above in (str(app), "app"):
        with pytest.raises(Refused, match="not the whole of line 1 of app/sub/find.js"):
            record(served, {**FIND, "file": f"{above}/src/link/../find.js"}, "yes")
        assert record(served, {**LINE, "file": f"{above}/src/link/../find.js"})["evidence"][0]["file"] == "app/sub/find.js"
    assert record(served, {**FIND, "file": "app/sub/../src/find.js"}, "yes")["evidence"][0]["file"] == "app/src/find.js"


def test_a_root_within_the_directory_is_enough_for_what_it_holds(deliveries):
    install(deliveries / "first/app")
    served = serve(deliveries, deliveries / "first/app/src")
    for file in ("app/src/find.js", str(deliveries / "first/app/src/find.js")):
        assert "unconfirmed" not in record(served, {**FIND, "file": file}, "yes")["evidence"][0]
    assert "unconfirmed" not in record(served, {"absent": "bundler", "in": "app/src"})["evidence"][0]
    with pytest.raises(Refused, match="leads outside the project"):
        record(served, {"absent": "bundler"})
    # Whether what is installed belongs to it is told by all of its own files, and they are not to be read.
    with pytest.raises(Refused, match="do not lie under a --root"):
        record(serve(deliveries, deliveries / "first/app/node_modules"), INSTALLED, "yes")


def test_a_directory_is_known_without_the_files_that_name_its_packages(deliveries):
    other = deliveries / "source"
    other.mkdir()
    (other / "main.js").write_text(USES, "utf-8")
    scan(deliveries, deliveries / "first/app", other)
    (deliveries / "first/app/package-lock.json").unlink()
    served = serve(deliveries, deliveries / "first", deliveries)
    assert "unconfirmed" not in record(served, {**FIND, "file": "source/main.js"}, "yes")["evidence"][0]
    assert "unconfirmed" not in record(served, FIND, "yes")["evidence"][0]
    assert record(served, {"absent": "bundler", "in": "source"})["evidence"][0]["files_searched"] == 1


def test_a_directory_may_hold_one_of_its_own_name(deliveries):
    outer = deliveries / "first/app"
    shutil.copytree(deliveries / "second/app", outer / "app")
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    inner = {**LINE, "file": "app/app/src/find.js"}
    assert "unconfirmed" not in record(served, FIND, "yes")["evidence"][0]
    assert "unconfirmed" not in record(served, inner)["evidence"][0]
    assert record(served, {**inner, "file": str(outer / "app/src/find.js")})["evidence"][0]["file"] == "app/app/src/find.js"
    (outer / "app/src/find.js").write_text(USES, "utf-8")       # as the outer one has it
    for file in ("app/app/src/find.js", str(outer / "app/src/find.js")):
        with pytest.raises(Refused, match="app/app/src/find.js is another file"):
            record(served, {**FIND, "file": file}, "yes")
    with pytest.raises(Refused, match="of the files of app/app/src is not what the scan read"):
        record(served, {"absent": "bundler", "in": "app/app/src"})


@pytest.mark.parametrize("inner, names", [("first/app", ["input-1/app", "input-2/app"]), ("first/app/src", ["app", "src"])])
def test_a_directory_given_twice_or_with_a_part_of_it_can_be_searched(deliveries, inner, names):
    scan(deliveries, deliveries / "first/app", deliveries / inner)
    result = json.loads((deliveries / "first/out/binwitness.json").read_text("utf-8"))
    assert [i["name"] for i in result["inputs"]] == names
    roots = [deliveries / "first", (deliveries / inner).parent]
    served = serve(deliveries, *roots)
    cited, = record(served, {"absent": "bundler"})["evidence"]
    assert cited["in"] == ", ".join(names) and "unconfirmed" not in cited
    assert record(served, {**FIND, "file": f"{names[0]}/src/find.js"}, "yes")["evidence"][0]["file"] == f"{names[0]}/src/find.js"
    assert "unconfirmed" not in record(served, {**FIND, "file": str(deliveries / "first/app/src/find.js")}, "yes")["evidence"][0]
    assert states(deliveries, *roots) == ["unchanged"] * 3
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert sorted(states(deliveries, *roots)) == ["changed", "unchanged", "unchanged"]


# ---- which of several copies a full path meant -------------------------------------------------------------------

@pytest.fixture
def copies(deliveries):
    """``second/app`` is the same as ``first/app``."""
    shutil.rmtree(deliveries / "second/app")
    shutil.copytree(deliveries / "first/app", deliveries / "second/app")
    return deliveries


ROOTS = [("first", "second"), ("second", "first"), (".",)]


@pytest.mark.parametrize("roots", ROOTS)
@pytest.mark.parametrize("cited", [{"absent": "bundler", "in": "{app}/src"}, {**FIND, "file": "{app}/src/find.js"}], ids=["a name", "a line"])
def test_what_was_said_of_one_copy_is_compared_with_that_copy(copies, roots, cited):
    cited = {key: value.replace("{app}", str(copies / "first/app")) if isinstance(value, str) else value for key, value in cited.items()}
    roots = [copies / root for root in roots]
    record(serve(copies, *roots), cited, "yes" if "file" in cited else "no")
    (copies / "second/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert states(copies, *roots) == ["unchanged"]
    (copies / "first/app/src/find.js").write_text(USES_NOT, "utf-8")
    assert states(copies, *roots) == ["not_checkable"]
    (copies / "first/app/src/find.js").write_text(USES, "utf-8")
    (copies / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    (copies / "second/app/src/later.js").unlink()
    assert states(copies, *roots) == ["unchanged" if "file" in cited else "changed"]
    shutil.rmtree(copies / "first/app")     # where it is gone, another that is the same will do, if it lies in a root
    assert states(copies, *roots) == ["not_checkable" if roots == [copies] else "unchanged"]


def test_what_was_said_of_two_copies_is_compared_with_both(copies):
    served = service, scan_id = serve(copies, copies)
    service.record_review(scan_id, FINDING, GLOB, "call", "yes", "why", [
        {**FIND, "file": str(copies / name / "app/src/find.js")} for name in ("first", "second")])
    assert states(copies, copies) == ["unchanged"]
    for name in ("first", "second"):
        (copies / name / "app/src/find.js").write_text(USES_NOT, "utf-8")
        assert states(copies, copies) == ["not_checkable"]
        (copies / name / "app/src/find.js").write_text(USES, "utf-8")
    assert served and states(copies, copies) == ["unchanged"]


def test_the_place_of_a_copy_is_kept_and_shown_to_nobody(copies, capsys):
    review = record(serve(copies, copies, access="full"), {**FIND, "file": str(copies / "first/app/src/find.js")}, "yes")
    kept, = json.loads((copies / "first/out/reviews.json").read_text("utf-8"))["reviews"]
    assert kept["basis"]["evidence"][0]["at"][0]["lies"] == "first/app" and str(copies) not in json.dumps(kept["basis"])
    digest = kept["basis"]["evidence"][0]["at"][0]["is"]
    service, scan_id = serve(copies, copies, access="full")
    assert cli.main(["reviews", str(copies / "first/out"), "--root", str(copies), "-o", str(copies / "table")]) == 0
    table = (copies / "table/reviews.csv").read_text("utf-8-sig")
    assert "app/src/find.js" in table
    for told in (review, service.list_reviews(scan_id), service.review_queue(scan_id), capsys.readouterr().out, table):
        assert digest not in str(told) and "'lies'" not in str(told)


def test_where_a_copy_lies_is_not_kept_below_the_root_of_a_disk(copies):
    root = Path(copies.anchor)
    record(serve(copies, root), {**FIND, "file": str(copies / "first/app/src/find.js")}, "yes")
    kept, = json.loads((copies / "first/out/reviews.json").read_text("utf-8"))["reviews"]
    assert [*kept["basis"]["evidence"][0]["at"][0]] == ["is"] and copies.name not in json.dumps(kept["basis"])
    assert states(copies, root) == ["not_checkable"] and states(copies, copies / "first") == ["unchanged"]


def test_the_next_scan_may_be_of_another_place(copies):
    record(serve(copies, copies), {"absent": "bundler", "in": str(copies / "first/app/src")})
    scan(copies, copies / "second/app")
    (copies / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert states(copies, copies / "second") == ["unchanged"]


@pytest.mark.skipif(os.name != "nt", reason="names differ in their letters alone")
def test_a_path_in_other_letters_is_the_same_file(deliveries):
    served = serve(deliveries, deliveries / "first")
    assert "unconfirmed" not in record(served, {"file": "app\\SRC\\Find.JS", "line": 1, "text": "import { glob } from 'globber'"}, "yes")["evidence"][0]
    assert "unconfirmed" not in record(served, {"absent": "bundler", "in": "app\\SRC"})["evidence"][0]


@pytest.mark.skipif(os.name != "nt", reason="there are no junctions")
def test_a_junction_is_a_link(deliveries):
    import _winapi
    app = deliveries / "first/app"
    _winapi.CreateJunction(str(deliveries / "second/app/src"), str(app / "src/shared"))
    _winapi.CreateJunction(str(app), str(app / "src/round"))
    scan(deliveries)
    answer = record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})["evidence"][0]
    assert answer["files_searched"] == 3 and answer["links_not_followed"] == 1 and "unconfirmed" not in answer


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_link_that_led_elsewhere_is_told_of_in_a_copy_too(deliveries):
    outside = deliveries / "shared.js"
    outside.write_text("import 'bundler'\n", "utf-8")
    (deliveries / "first/app/src/shared.js").symlink_to(outside)
    scan(deliveries)
    outside.unlink()
    served = serve(deliveries, deliveries / "first")
    assert record(served, {"absent": "bundler"})["evidence"][0]["links_not_followed"] == 1
    (deliveries / "first/app/src/shared.js").unlink()
    with pytest.raises(Refused, match="1 of the files of app is not what the scan read") as refused:
        record(served, {"absent": "bundler"})
    assert str(outside) not in str(refused.value)


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_link_within_the_directory_is_not_one_that_leads_elsewhere(deliveries):
    (deliveries / "first/app/src/same.js").symlink_to("other.js")
    scan(deliveries)
    served = serve(deliveries, deliveries / "first")
    assert "links_not_followed" not in record(served, {"absent": "bundler"})["evidence"][0]


@pytest.mark.skipif(os.name == "nt", reason="links take a right that this user may lack")
def test_a_link_by_the_name_of_a_lock_file_does_not_stand_in_for_a_file(deliveries):
    outside = deliveries / "shared.lock"
    outside.write_text("", "utf-8")
    (deliveries / "first/app/yarn.lock").symlink_to(outside)
    scan(deliveries)
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    (deliveries / "first/app/src/other.js").unlink()
    with pytest.raises(Refused, match="1 of the files of app is not what the scan read"):
        record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})


# ---- when the directory that was scanned has another name now ----------------------------------------------------

@pytest.fixture
def renamed(deliveries):
    """``first/app-old`` is what was scanned, and ``first/app`` another version."""
    (deliveries / "first/app").rename(deliveries / "first/app-old")
    shutil.copytree(deliveries / "second/app", deliveries / "first/app")
    return deliveries


OLD_FIND = {**FIND, "file": "{old}/src/find.js"}


def of_old(renamed, cited):
    return {key: value.replace("{old}", str(renamed / "first/app-old")) if isinstance(value, str) else value for key, value in cited.items()}


@pytest.mark.parametrize("root", ["first", ".", "first/app-old", "first/app-old/src"])
@pytest.mark.parametrize("cited, shown", [({"absent": "bundler", "in": "{old}"}, "app"), ({"absent": "bundler", "in": "{old}/src"}, "app/src"),
                                          (OLD_FIND, "app/src/find.js")], ids=["the whole", "a part", "a line"])
def test_the_directory_that_was_scanned_is_known_by_what_it_holds(renamed, root, cited, shown):
    if root.endswith("src") and shown == "app":
        pytest.skip("does not lie under that root")
    item, = record(serve(renamed, renamed / root), of_old(renamed, cited), "yes" if "file" in cited else "no")["evidence"]
    assert item.get("in", item.get("file")) == shown and "unconfirmed" not in item
    assert states(renamed, renamed / root) == ["unchanged"]
    (renamed / "first/app-old/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert states(renamed, renamed / root) == ["changed" if "absent" in cited else "unchanged"]
    (renamed / "first/app-old/src/find.js").write_text(USES_NOT, "utf-8")
    assert states(renamed, renamed / root) == ["not_checkable"]


def test_the_command_line_finds_it_too(renamed, capsys):
    record(serve(renamed, renamed / "first"), of_old(renamed, OLD_FIND), "yes")
    for root in ("first", "first/app-old"):
        assert cli.main(["reviews", str(renamed / "first/out"), "--root", str(renamed / root), "-o", str(renamed / "table")]) == 0
        with (renamed / "table/reviews.csv").open(encoding="utf-8-sig", newline="") as handle:
            assert [row["evidence now"] for row in csv.DictReader(handle)] == ["unchanged"]
    assert "app-old" not in capsys.readouterr().out + (renamed / "table/reviews.csv").read_text("utf-8-sig")


@pytest.mark.parametrize("cited", [ABSENT, FIND, LINE], ids=["a name", "a line of the one", "a line of the other"])
def test_its_old_name_means_what_lies_there_now(renamed, cited):
    served = service, scan_id = serve(renamed, renamed / "first")
    record(served, of_old(renamed, OLD_FIND), "yes")
    service.review_queue(scan_id)       # looks at the one that a review speaks of
    with pytest.raises(Refused, match="not as it was scanned"):
        record(served, cited)


def test_what_occurs_in_it_is_said_to_occur(renamed):
    with pytest.raises(Refused, match="globber occurs in 1 file of app;"):
        record(serve(renamed, renamed / "first"), of_old(renamed, {"absent": "globber", "in": "{old}"}))


@pytest.mark.parametrize("cited", [{"absent": "bundler", "in": "{old}"}, {"absent": "bundler", "in": "{old}/src"}, OLD_FIND],
                         ids=["the whole", "a part", "a line"])
def test_by_another_name_it_has_to_be_as_it_was_scanned_all_the_same(renamed, cited):
    (renamed / "first/app-old/src/find.js").write_text(USES + "// later\n", "utf-8")
    for access, place in (("full", "the directory app-old under --root number 1 is"), ("library", "the directory under --root number 1 is")):
        with pytest.raises(Refused, match=f"{place} not as it was scanned") as refused:
            record(serve(renamed, renamed / "first", access=access), of_old(renamed, cited), "yes")
        assert str(renamed) not in str(refused.value)


def test_what_came_after_the_scan_is_not_in_it_by_another_name_either(renamed):
    old = renamed / "first/app-old"
    (old / "src/later.js").write_text("export const later = 1\n", "utf-8")
    (old / "later").mkdir()
    served = serve(renamed, renamed / "first")
    for cited in ({"file": str(old / "src/later.js"), "line": 1, "text": "export const later = 1"}, {"absent": "bundler", "in": str(old / "later")}):
        with pytest.raises(Refused, match="app/.*later.* is not in what the scan read: scan again"):
            record(served, cited)
    (old / "src/later.js").write_text("import 'bundler'\n", "utf-8")
    with pytest.raises(Refused, match="occurs in 1 file.*The scan did not read that file"):
        record(served, {"absent": "bundler", "in": str(old)})


@pytest.mark.parametrize("app", ["app", "app-old"])
def test_a_file_that_was_moved_within_it_is_not_the_one_that_lay_there(renamed, app):
    shutil.rmtree(renamed / "first/app")
    (renamed / "first/app-old").rename(renamed / "first/app")
    (renamed / "first/app/index.js").write_text("export const main = 1\n", "utf-8")
    scan(renamed)
    (renamed / "first/app").rename(renamed / "first" / app) if app != "app" else None
    (renamed / "first" / app / "index.js").rename(renamed / "first" / app / "src/index.js")
    with pytest.raises(Refused, match="app/src/index.js is not in what the scan read"):
        record(serve(renamed, renamed / "first"), {"file": str(renamed / "first" / app / "src/index.js"), "line": 1, "text": "export const main = 1"})


def test_what_lies_around_it_does_not_hide_it(deliveries):
    """A directory above has the same license, folders of the same names, or the very name that was scanned."""
    (deliveries / "first/app/LICENSE").write_text("Do as you please.\n", "utf-8")
    scan(deliveries)
    outer = deliveries / "app"
    (outer / "src").mkdir(parents=True)
    (outer / "LICENSE").write_text("Do as you please.\n", "utf-8")
    (outer / "package.json").write_text("{}", "utf-8")
    (deliveries / "first/app").rename(outer / "delivered")
    for root in (deliveries, outer, outer / "delivered"):
        for cited in ({**FIND, "file": str(outer / "delivered/src/find.js")}, {"absent": "bundler", "in": str(outer / "delivered")}):
            assert "unconfirmed" not in record(serve(deliveries, root), cited, "yes")["evidence"][0]
        assert set(states(deliveries, root)) == {"unchanged"}


def test_it_may_lie_within_another_version_that_took_its_name(renamed):
    """At its top the other version is the same."""
    (renamed / "first/app-old").rename(renamed / "first/app/before")
    before = renamed / "first/app/before"
    for root in ("first", "first/app", "first/app/before"):
        for cited in ({**FIND, "file": str(before / "src/find.js")}, {"absent": "bundler", "in": str(before)}):
            assert "unconfirmed" not in record(serve(renamed, renamed / root), cited, "yes")["evidence"][0]
        assert set(states(renamed, renamed / root)) == {"unchanged"}
    with pytest.raises(Refused, match="app/src/find.js is another file"):
        record(serve(renamed, renamed / "first"), {**LINE, "file": str(renamed / "first/app/src/find.js")})


def test_a_copy_of_all_of_it_that_was_put_into_it_since_is_a_copy(deliveries):
    app = deliveries / "first/app"
    shutil.copytree(app, deliveries / "copy")
    (deliveries / "copy").rename(app / "copy")
    served = serve(deliveries, deliveries / "first")
    cited = {**FIND, "file": str(app / "copy/src/find.js")}
    assert record(served, cited, "yes")["evidence"][0]["file"] == "app/src/find.js"
    with pytest.raises(Refused, match="app/copy/src/find.js is not in what the scan read"):
        record(served, {**FIND, "file": "app/copy/src/find.js"}, "yes")
    (app / "copy/src/find.js").write_text(USES + "// later\n", "utf-8")
    with pytest.raises(Refused):
        record(served, cited, "yes")


@pytest.mark.parametrize("scanned", ["is as it was", "is changed in another place"])
def test_a_folder_in_it_may_have_the_name_it_had(deliveries, scanned):
    """As with many a framework: the folder has files of the same names, too."""
    inner, old = deliveries / "first/app/app", deliveries / "first/app-old"
    fill(inner, USES_NOT)
    (inner / "README.md").write_text("The inner one.\n", "utf-8")
    scan(deliveries)
    (deliveries / "first/app").rename(old)
    if scanned != "is as it was":
        (old / "package.json").write_text("{}", "utf-8")
        (old / "later").mkdir()
    for root in (deliveries / "first", old):
        served = serve(deliveries, root)
        for file, line in (("src/find.js", FIND), ("app/src/find.js", LINE)):
            assert record(served, {**line, "file": str(old / file)}, "yes")["evidence"][0]["file"] == f"app/{file}"
        for folder in ("src", "app", "app/src"):
            assert record(served, {"absent": "bundler", "in": str(old / folder)})["evidence"][0]["in"] == f"app/{folder}"
        with pytest.raises(Refused, match="occurs in [12] files? of app[;:]" if scanned == "is as it was" else "1 of the files of app is not"):
            record(served, {"absent": "glob", "in": str(old)})
    served = serve(deliveries, old)
    for file, line in (("src/find.js", FIND), ("app/src/find.js", LINE)):
        assert record(served, {**line, "file": f"app/{file}"}, "yes")["evidence"][0]["file"] == f"app/{file}"
    if scanned == "is as it was":
        everything = sum(path.suffix in {".js", ".json"} for path in old.rglob("*") if "node_modules" not in path.parts)
        assert record(served, {"absent": "bundler"})["evidence"][0]["files_searched"] == everything
    assert set(states(deliveries, old)) == {"unchanged"}


@pytest.mark.parametrize("name", ["app", "old"])
def test_a_directory_may_hold_nothing_but_a_folder_of_its_name(deliveries, name):
    """So the one it lies in looks like it from outside, and so may the folder."""
    app, now = deliveries / "first/app", deliveries / "new" / name
    app.rename(deliveries / "inner")
    app.mkdir()
    (deliveries / "inner").rename(app / "app")
    scan(deliveries)
    now.parent.mkdir()
    app.rename(now)
    for root in (deliveries / "new", now):
        served = serve(deliveries, root)
        assert record(served, {**FIND, "file": str(now / "app/src/find.js")}, "yes")["evidence"][0]["file"] == "app/app/src/find.js"
        for folder, shown in ((now, "app"), (now / "app", "app/app"), (now / "app/src", "app/app/src")):
            assert record(served, {"absent": "bundler", "in": str(folder)})["evidence"][0]["in"] == shown
    assert record(served, {**FIND, "file": "app/app/src/find.js"}, "yes")["evidence"][0]["file"] == "app/app/src/find.js"


def test_a_directory_unpacked_into_others_of_its_name(deliveries):
    outer = deliveries / "new/app/app"
    outer.mkdir(parents=True)
    (deliveries / "first/app").rename(outer / "app")
    for root in (deliveries, deliveries / "new", outer, outer / "app"):
        served = serve(deliveries, root)
        assert record(served, {**FIND, "file": str(outer / "app/src/find.js")}, "yes")["evidence"][0]["file"] == "app/src/find.js"
        assert record(served, {"absent": "bundler", "in": str(outer / "app")})["evidence"][0]["in"] == "app"


def test_of_two_that_are_alike_at_the_top_and_have_new_names_each_is_known(deliveries):
    first, second = deliveries / "first/app", deliveries / "first/api"
    shutil.copytree(first, second)
    (second / "src/find.js").write_text(USES_NOT, "utf-8")
    scan(deliveries, first, second)
    first.rename(deliveries / "first/one")
    second.rename(deliveries / "first/two")
    served = serve(deliveries, deliveries / "first")
    assert record(served, {**FIND, "file": str(deliveries / "first/one/src/find.js")}, "yes")["evidence"][0]["file"] == "app/src/find.js"
    assert record(served, {"absent": "globber", "in": str(deliveries / "first/two/src")})["evidence"][0]["in"] == "api/src"


@pytest.fixture
def gone_through(monkeypatch):
    """The directories that were read as a whole."""
    walked, walk = [], scanned_files.walk
    monkeypatch.setattr(scanned_files, "walk", lambda top, left_out: walked.append(top) or walk(top, left_out))
    return walked


@pytest.mark.parametrize("order", [1, -1])
@pytest.mark.parametrize("manifest", ["same", "another"])
def test_of_two_roots_with_new_names_the_one_that_was_scanned_is_meant(deliveries, manifest, order):
    one, other = deliveries / "one", deliveries / "other"
    (deliveries / "first/app").rename(one)
    (deliveries / "second/app").rename(other)
    if manifest == "another":
        (other / "package.json").write_text("{}", "utf-8")
    served = serve(deliveries, *[one, other][::order])
    assert record(served, {**FIND, "file": "app/src/find.js"}, "yes")["evidence"][0]["file"] == "app/src/find.js"
    assert record(served, {"absent": "bundler"})["evidence"][0]["in"] == "app"


def test_two_that_were_scanned_are_told_apart_by_what_lies_directly_in_them(deliveries, gone_through):
    first, second = deliveries / "first/app", deliveries / "first/api"
    shutil.copytree(first, second)
    (second / "package.json").write_text("{}", "utf-8")
    scan(deliveries, first, second)
    gone_through.clear()
    for app, new in ((first, "x"), (second, "w")):
        assert record(serve(deliveries, deliveries / "first"), {**FIND, "file": str(app / "src/find.js")}, "yes")["evidence"][0]["file"] == f"{app.name}/src/find.js"
        app.rename(app.with_name(new))
        assert record(serve(deliveries, deliveries / "first"), {**FIND, "file": str(app.with_name(new) / "src/find.js")}, "yes")["evidence"][0]["file"] == f"{app.name}/src/find.js"
    assert not gone_through


def test_no_file_outside_the_roots_is_read_to_tell(renamed, monkeypatch):
    app = renamed / "first/app-old"
    (renamed / "secret.json").write_text((app / "package.json").read_text("utf-8"), "utf-8")
    try:
        (app / "package.json").unlink()
        (app / "package.json").symlink_to(renamed / "secret.json")
    except OSError:
        without_links()
    read, content = [], scanned_files.content
    monkeypatch.setattr(scanned_files, "content", lambda path, status: read.append(path) or content(path, status))
    for root in (app, app / "src"):
        assert record(serve(renamed, root), of_old(renamed, OLD_FIND), "yes")["evidence"][0]["file"] == "app/src/find.js"
        assert all(path.resolve().is_relative_to(root) for path in read) and (read or root != app)
        read.clear()


def test_one_that_was_cited_by_way_of_a_link_from_elsewhere_is_found_again(renamed):
    (renamed / "first/deep").mkdir()
    (renamed / "first/app-old").rename(renamed / "first/deep/app-old")
    try:
        (renamed / "way").symlink_to(renamed / "first/deep", target_is_directory=True)
    except OSError:
        without_links()
    record(serve(renamed, renamed / "first"), {**FIND, "file": str(renamed / "way/app-old/src/find.js")}, "yes")
    assert states(renamed, renamed / "first") == ["unchanged"]


def test_a_folder_above_that_has_a_file_of_the_same_name_is_not_like_it(renamed):
    """As the one that holds all of a user's work often has."""
    shutil.copy(renamed / "first/app/package.json", renamed)
    (renamed / "first/other").mkdir()
    (renamed / "first/other/find.js").write_text(USES, "utf-8")
    for root in (renamed, renamed / "first"):
        with pytest.raises(Refused, match="not among the files of this scan"):
            record(serve(renamed, root), {**FIND, "file": str(renamed / "first/other/find.js")})


@pytest.mark.parametrize("order", [1, -1])
def test_all_roots_that_are_as_it_was_scanned_are_searched(deliveries, order):
    one, other = deliveries / "one", deliveries / "other"
    shutil.copytree(deliveries / "first/app", one)
    (deliveries / "first/app").rename(other)
    served = serve(deliveries, *[one, other][::order])
    assert record(served, {"absent": "bundler"})["evidence"][0]["in"] == "app"
    (other / "later.js").write_text("bundler()\n", "utf-8")
    with pytest.raises(Refused, match="bundler occurs in 1 file of app"):
        record(served, {"absent": "bundler"})


def test_an_old_result_is_known_by_name_on_a_full_path(deliveries):
    (deliveries / "first/out/project-files.json").unlink()
    app = deliveries / "first/app"
    for root in (deliveries / "first", app):
        for cited, verdict in (({**FIND, "file": str(app / "src/find.js")}, "yes"), ({"absent": "bundler", "in": str(app)}, "no")):
            assert record(serve(deliveries, root), cited, verdict)["evidence"][0]["unconfirmed"] is True


def test_a_line_may_be_cited_though_most_of_the_directory_is_gone(deliveries):
    app = deliveries / "first/app"
    for number in range(9):
        (app / f"part{number}.js").write_text("export {}\n", "utf-8")
    scan(deliveries)
    for file in app.glob("part*"):
        file.unlink()
    served = serve(deliveries, deliveries / "first")
    assert "unconfirmed" not in record(served, {**FIND, "file": str(app / "src/find.js")}, "yes")["evidence"][0]
    with pytest.raises(Refused, match="files of app that the scan read are gone"):
        record(served, {"absent": "bundler", "in": str(app)})


def test_a_folder_in_it_may_be_more_like_it_at_the_top(deliveries):
    """Than it is itself, after a change: but it lacks some of it."""
    app, old = deliveries / "first/app", deliveries / "first/app-old"
    fill(app / "app", USES_NOT)
    for number in range(9):
        (app / f"src/part{number}.js").write_text("export {}\n", "utf-8")
    for folder in ("", "app/"):
        (app / folder / "settings.json").write_text('{"same": 1}', "utf-8")
    scan(deliveries)
    app.rename(old)
    for file in old.glob("*.json"):
        file.write_text('{"changed": 1}', "utf-8")
    served = serve(deliveries, deliveries / "first")
    for file, line in (("src/find.js", FIND), ("app/src/find.js", LINE)):
        assert record(served, {**line, "file": str(old / file)}, "yes")["evidence"][0]["file"] == f"app/{file}"


def test_a_copy_of_most_of_it_that_was_put_into_it_since_is_no_copy(deliveries):
    app = deliveries / "first/app"
    (app / "index.js").write_text("export const main = 1\n", "utf-8")
    scan(deliveries)
    shutil.copytree(app / "src", app / "backup/src")
    with pytest.raises(Refused, match="app/backup/src/find.js is not in what the scan read"):
        record(serve(deliveries, deliveries / "first"), {**FIND, "file": str(app / "backup/src/find.js")}, "yes")


def test_one_that_lost_a_file_is_not_gone_through(deliveries, gone_through):
    """Nor does what no search comes by make up for it."""
    app = deliveries / "first/app"
    (app / "index.js").write_text("export const main = 1\n", "utf-8")
    (app / "logo.png").write_bytes(b"\x89PNG\0\0")
    scan(deliveries)
    (app / "index.js").unlink()
    gone_through.clear()
    with pytest.raises(Refused, match="files of app that the scan read are gone"):
        record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    assert not gone_through


def test_what_lies_above_the_root_is_not_read_to_tell_two_apart(deliveries, gone_through):
    first, second = deliveries / "first/app", deliveries / "first/api"
    shutil.copytree(first, second)
    scan(deliveries, first, second)
    first.rename(deliveries / "first/one")
    gone_through.clear()
    record(serve(deliveries, deliveries / "first/one/src"), {**FIND, "file": str(deliveries / "first/one/src/find.js")}, "yes")
    assert not gone_through


def test_of_two_that_are_the_same_each_goes_by_its_name(deliveries):
    first, second = deliveries / "first/app", deliveries / "first/api"
    shutil.copytree(first, second)
    for order in ((first, second), (second, first)):
        scan(deliveries, *order)
        for app in order:
            assert record(serve(deliveries, deliveries / "first"), {**FIND, "file": str(app / "src/find.js")}, "yes")["evidence"][0]["file"] == f"{app.name}/src/find.js"


def test_a_file_that_the_scan_did_not_read_is_not_missing(deliveries):
    with (deliveries / "first/app/large.js").open("wb") as handle:
        handle.truncate(scanned_files.FILE_MAX_BYTES + 1)
    scan(deliveries)
    assert record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})["evidence"][0]["in"] == "app"


@pytest.mark.parametrize("folder", ["later", "app"])
def test_a_folder_that_came_later_is_not_taken_for_what_was_scanned(deliveries, folder):
    """Though it holds a file that the scan read elsewhere, and by the name of what was scanned."""
    app = deliveries / "first/app"
    (app / folder).mkdir()
    shutil.copy(app / "package.json", app / folder)
    line = (app / "package.json").read_text("utf-8").split("\n")[0]
    served = serve(deliveries, deliveries / "first")
    for cited in ({"file": str(app / folder / "package.json"), "line": 1, "text": line}, {"absent": "bundler", "in": str(app / folder)}):
        with pytest.raises(Refused, match="is not in what the scan read|not among"):
            record(served, cited, "yes" if "file" in cited else "no")


def test_of_two_that_were_scanned_one_that_lost_a_file_is_not_taken_for_the_other(deliveries):
    """The other had a folder of the same name and nothing else."""
    first, second = deliveries / "first/app", deliveries / "first/other"
    (second / "src").mkdir(parents=True)
    (second / "src/one.js").write_text("export const one = 1\n", "utf-8")
    (first / "index.js").write_text("export const main = 1\n", "utf-8")
    scan(deliveries, first, second)
    (first / "index.js").unlink()
    assert record(serve(deliveries, deliveries / "first"), {**FIND, "file": str(first / "src/find.js")}, "yes")["evidence"][0]["file"] == "app/src/find.js"


def test_two_that_were_scanned_may_have_each_others_name(deliveries):
    fill(deliveries / "first/other", USES_NOT)
    (deliveries / "first/other/README.md").write_text("The other.\n", "utf-8")
    scan(deliveries, deliveries / "first/app", deliveries / "first/other")
    for name, now in (("app", "third"), ("other", "app"), ("third", "other")):
        (deliveries / "first" / name).rename(deliveries / "first" / now)
    served = serve(deliveries, deliveries / "first")
    for now, was, line in (("other", "app", FIND), ("app", "other", LINE)):
        assert record(served, {**line, "file": str(deliveries / "first" / now / "src/find.js")}, "yes")["evidence"][0]["file"] == f"{was}/src/find.js"
        assert record(served, {"absent": "bundler", "in": str(deliveries / "first" / now)})["evidence"][0]["in"] == was
        with pytest.raises(Refused, match=f"{was}/src/find.js is another file"):
            record(served, {**line, "file": f"{was}/src/find.js"}, "yes")
    assert states(deliveries, deliveries / "first") == ["unchanged"] * 4


def test_as_the_root_it_goes_by_the_name_in_the_scan(renamed):
    """Whoever gives it to the server says which it is."""
    served = serve(renamed, renamed / "first/app-old")
    assert "unconfirmed" not in record(served, FIND, "yes")["evidence"][0]
    assert "unconfirmed" not in record(served, {"absent": "bundler"})["evidence"][0]
    with pytest.raises(Refused, match="occurs in 1 file of app/src"):
        record(served, ABSENT)
    assert states(renamed, renamed / "first/app-old") == ["unchanged"] * 2
    assert states(renamed, renamed / "first") == ["not_checkable"] * 2
    (renamed / "first/app-old/src/find.js").write_text(USES_NOT, "utf-8")
    assert states(renamed, renamed / "first/app-old") == ["not_checkable"] * 2
    with pytest.raises(Refused, match="that is --root number 1 is not as it was scanned"):
        record(served, FIND, "yes")


def test_nothing_is_told_of_what_a_link_leads_to_outside_the_roots(renamed):
    said = set()
    for number, folder in enumerate(("first/app-old", "first/db")):
        link = renamed / f"second/link{number}"
        try:
            link.symlink_to(renamed / folder, target_is_directory=True)
        except OSError:
            without_links()
        with pytest.raises(Refused) as refused:
            record(serve(renamed, renamed / "second"), {**FIND, "file": str(link / "src/find.js")})
        said.add(str(refused.value).replace(link.name, "it"))
    assert len(said) == 1


@pytest.mark.parametrize("cited", ["the root", "its name in the scan", "a package"])
def test_a_directory_that_lacks_what_was_scanned_is_not_gone_through(deliveries, monkeypatch, cited):
    """A --root may hold much else, and to read all of that would take minutes."""
    install(deliveries)
    (deliveries / "src/deep").mkdir(parents=True)
    (deliveries / "src/deep/one.js").write_text("export const one = 1\n", "utf-8")
    if cited == "its name in the scan":
        shutil.rmtree(deliveries / "first/app")
    walked = []
    monkeypatch.setattr(scanned_files, "walk", lambda top, left_out: walked.append(top) or iter(()))
    served = serve(deliveries, deliveries)
    with pytest.raises(Refused, match="files of app that the scan read are gone: the directory that is --root number 1 is not as it was scanned"):
        record(served, {"the root": {"absent": "bundler", "in": str(deliveries)}, "its name in the scan": {"absent": "bundler", "in": "app"},
                        "a package": {**INSTALLED, "file": str(deliveries / "node_modules/other/index.js")}}[cited])
    assert not walked


def test_nor_is_one_that_only_looks_as_much_like_it(renamed, monkeypatch):
    """Of what lies directly in it, each has one folder of the name and nothing else that is the same."""
    outer = renamed / "outer"
    outer.mkdir()
    (renamed / "first/app-old").rename(outer / "src")
    for file in (outer / "src").glob("*.json"):
        file.write_text("{}", "utf-8")
    walked, walk = [], scanned_files.walk
    monkeypatch.setattr(scanned_files, "walk", lambda top, left_out: walked.append(top) or walk(top, left_out))
    served = serve(renamed, outer)
    assert record(served, {**FIND, "file": str(outer / "src/src/find.js")}, "yes")["evidence"][0]["file"] == "app/src/find.js"
    assert record(served, {"absent": "bundler", "in": str(outer / "src/src")})["evidence"][0]["in"] == "app/src"
    assert outer not in walked


def test_one_that_lost_a_file_is_still_more_like_it_than_a_folder_in_it(deliveries):
    app = deliveries / "first/app"
    (app / "index.js").write_text("export const main = 1\n", "utf-8")
    scan(deliveries)
    for file in app.glob("*.json"):
        file.write_text("{}", "utf-8")
    app.rename(deliveries / "first/one")
    (deliveries / "first/one/index.js").rename(deliveries / "first/one/src/index.js")
    served = serve(deliveries, deliveries / "first")
    with pytest.raises(Refused, match="app/src/index.js is not in what the scan read"):
        record(served, {"file": str(deliveries / "first/one/src/index.js"), "line": 1, "text": "export const main = 1"})
    assert record(served, {**FIND, "file": str(deliveries / "first/one/src/find.js")}, "yes")["evidence"][0]["file"] == "app/src/find.js"


def test_a_package_in_it_is_cited_as_before(renamed):
    old = renamed / "first/app-old"
    install(old)
    (old / "node_modules/other/package.json").write_text("{}", "utf-8")
    (old / "node_modules/other/src").mkdir()
    cited = {**INSTALLED, "file": str(old / "node_modules/other/index.js")}
    item, = record(serve(renamed, renamed / "first"), cited, "yes")["evidence"]
    assert item["file"] == INSTALLED["file"] and item["unconfirmed"] is True
    (old / "src/other.js").write_text("export const other = 2\n", "utf-8")
    with pytest.raises(Refused, match="1 of the files of app is not what the scan read"):
        record(serve(renamed, renamed / "first"), cited, "yes")


def test_of_two_that_were_scanned_each_is_known_by_its_own(deliveries):
    other = deliveries / "source"
    (other / "src").mkdir(parents=True)
    (other / "main.js").write_text(USES, "utf-8")
    (other / "src/find.js").write_text(USES_NOT, "utf-8")
    scan(deliveries, deliveries / "first/app", other)
    (deliveries / "first/app").rename(deliveries / "first/one")
    other.rename(deliveries / "first/two")
    served = serve(deliveries, deliveries / "first")
    for name, was in (("one", "app"), ("two", "source")):
        assert record(served, {"absent": "bundler", "in": str(deliveries / "first" / name)})["evidence"][0]["in"] == was
        assert record(served, {"absent": "bundler", "in": str(deliveries / "first" / name / "src")})["evidence"][0]["in"] == f"{was}/src"
    assert states(deliveries, deliveries / "first") == ["unchanged"] * 4


def test_what_has_nothing_of_it_is_not_among_its_files(renamed):
    other = renamed / "first/other"
    (other / "docs").mkdir(parents=True)
    (other / "docs/find.js").write_text(USES, "utf-8")
    for cited in ({**FIND, "file": str(other / "docs/find.js")}, {"absent": "bundler", "in": str(other)}):
        with pytest.raises(Refused, match="not among the files of this scan.*by its full path when.*has another name now"):
            record(serve(renamed, renamed / "first"), cited)


def test_without_a_record_only_its_name_tells(renamed):
    (renamed / "first/out/project-files.json").unlink()
    with pytest.raises(Refused, match="not among the files of this scan"):
        record(serve(renamed, renamed / "first"), of_old(renamed, OLD_FIND), "yes")


def test_nothing_is_told_of_one_that_lies_outside_the_roots(renamed):
    said = set()
    for folder in ("app-old", "none"):
        with pytest.raises(Refused) as refused:
            record(serve(renamed, renamed / "second"), {**FIND, "file": str(renamed / "first" / folder / "src/find.js")})
        said.add(str(refused.value).replace(folder, "it"))
    assert len(said) == 1


def test_a_path_from_the_root_means_that_copy_as_well(renamed):
    served = serve(renamed, renamed / "first")
    assert record(served, {**FIND, "file": "app-old/src/find.js"}, "yes")["evidence"][0]["file"] == "app/src/find.js"
    assert record(served, {"absent": "bundler", "in": "app-old"})["evidence"][0]["in"] == "app"
    assert states(renamed, renamed / "first") == ["unchanged"] * 2


# ---- later, and in the queue ---------------------------------------------------------------------------------


def listed(deliveries, *roots, **chosen):
    service, scan_id = serve(deliveries, *roots)
    return service.list_reviews(scan_id, **chosen)


def test_what_cannot_be_told_says_why(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    for root, says in (("second", "are not those that were scanned"), ("results", "are not at hand")):
        (deliveries / root).mkdir(exist_ok=True)
        told = listed(deliveries, deliveries / root)["reviews"][0]
        assert told["evidence_now"] == "not_checkable" and says in told["evidence_now_because"]
    (deliveries / "first/out/project-files.json").unlink()
    told = listed(deliveries, deliveries / "first")["reviews"][0]
    assert told["evidence_now"] == "not_checkable" and "it is not known whether" in told["evidence_now_because"]


def test_a_line_whose_record_is_lost_is_not_said_to_be_unchanged(deliveries):
    record(serve(deliveries, deliveries / "first"), FIND, "yes")
    assert states(deliveries, deliveries / "first") == ["unchanged"]
    (deliveries / "first/out/project-files.json").unlink()
    assert states(deliveries, deliveries / "first") == ["not_checkable"]


def test_what_is_gone_from_the_directory_makes_it_another_until_it_is_scanned_again(deliveries):
    record(serve(deliveries, deliveries / "first"), FIND, "yes")
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler", "in": "app/src"})
    shutil.rmtree(deliveries / "first/app/src")
    assert states(deliveries, deliveries / "first") == ["not_checkable"] * 2
    for cited in (FIND, {"absent": "bundler", "in": "app/src"}):
        with pytest.raises(Refused, match="is gone: the directory under --root number 1 is not as it was scanned"):
            record(serve(deliveries, deliveries / "first"), cited)
    scan(deliveries)
    assert states(deliveries, deliveries / "first") == ["changed"] * 2


def test_a_name_is_not_said_to_be_absent_still_where_no_source_is_left(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    shutil.rmtree(deliveries / "first/app/src")
    scan(deliveries)
    told = listed(deliveries, deliveries / "first")["reviews"][0]
    assert told["evidence_now"] == "not_checkable" and "no source file any more" in told["evidence_now_because"]


def test_a_name_in_a_new_file_changes_what_was_said_of_the_project(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    (deliveries / "first/app/src/later.js").write_text("export const later = 1\n", "utf-8")
    assert states(deliveries, deliveries / "first") == ["unchanged"]
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert states(deliveries, deliveries / "first") == ["changed"]


def queue(deliveries, *roots):
    service, scan_id = serve(deliveries, *roots)
    return service.review_queue(scan_id)


def test_an_answer_of_the_same_scan_comes_back_when_the_project_changed(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    now = queue(deliveries, deliveries / "first")
    assert now["counts"]["not_analysed"] == {"pairs": 1, "reviewed": 1} and not now["queue"] and "not_confirmed" not in now
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    now = queue(deliveries, deliveries / "first")
    assert now["counts"]["not_analysed"] == {"pairs": 1, "reviewed": 0}
    assert now["queue"][0]["findings"][0]["evidence_changed_for"] == ["call"]


def test_what_is_not_confirmed_is_counted_apart_and_can_be_listed(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    record(serve(deliveries, deliveries / "first"), FIND, "yes")
    assert "not_confirmed" not in queue(deliveries, deliveries / "first")
    now = queue(deliveries, deliveries / "second")
    assert not now["queue"] and now["counts"]["not_analysed"] == {"pairs": 1, "reviewed": 1, "of_these_not_confirmed": 1}
    assert now["not_confirmed"] == {"not_checkable": 1} and "list_reviews" in now["not_confirmed_means"]
    told = listed(deliveries, deliveries / "second", evidence_now="not_checkable")
    assert [r["evidence"][0]["file"] for r in told["reviews"]] == ["app/src/find.js"] and told["total"] == 1    # not the answer it replaced
    assert not listed(deliveries, deliveries / "second", evidence_now="unchanged")["reviews"]
    assert listed(deliveries, deliveries / "first", evidence_now="unchanged")["total"] == 1
    with pytest.raises(Refused, match="evidence_now is one of"):
        listed(deliveries, evidence_now="known")


def test_a_pair_that_comes_back_is_not_counted_as_answered_as_well(deliveries):
    service, scan_id = serve(deliveries, deliveries / "first")
    install(deliveries / "first/app")
    service.record_review(scan_id, FINDING, GLOB, "input", "yes", "why", [INSTALLED])
    now = queue(deliveries, deliveries / "first")
    assert now["not_confirmed"] == {"not_checkable": 1} and not now["queue"]
    service.record_review(scan_id, FINDING, GLOB, "call", "no", "why", [{"absent": "bundler"}])
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    now = queue(deliveries, deliveries / "first")
    assert now["queue"][0]["findings"][0]["evidence_changed_for"] == ["call"] and "not_confirmed" not in now
    assert now["counts"]["not_analysed"] == {"pairs": 1, "reviewed": 0}


def test_an_answer_without_evidence_is_counted_apart(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert queue(deliveries, deliveries / "first")["queue"]
    service, scan_id = serve(deliveries, deliveries / "first")
    service.record_review(scan_id, FINDING, GLOB, "call", "unsure", "why", [])
    now = queue(deliveries, deliveries / "first")
    assert not now["queue"] and now["counts"]["not_analysed"] == {"pairs": 1, "reviewed": 1, "of_these_not_confirmed": 1}
    assert now["not_confirmed"] == {"not_checkable": 1} and "without evidence" in now["not_confirmed_means"]
    assert listed(deliveries, deliveries / "first", evidence_now="not_checkable")["reviews"][-1]["verdict"] == "unsure"


def test_what_there_was_no_time_for_is_counted_apart_too(deliveries, monkeypatch):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    monkeypatch.setattr(basis, "compare_all", lambda seen, records: [(basis.NOT_COMPARED, None) for _ in records])
    now = queue(deliveries, deliveries / "first")
    assert now["not_confirmed"] == {"not_compared_yet": 1} and now["counts"]["not_analysed"]["of_these_not_confirmed"] == 1


def test_an_answer_that_nothing_confirms_does_not_settle_what_has_changed(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    kept = deliveries / "first/out/project-files.json"
    text = kept.read_text("utf-8")
    kept.unlink()
    record(serve(deliveries, deliveries / "first"), FIND, "yes")
    for lost in (True, False):
        if not lost:
            kept.write_text(text, "utf-8")
        assert queue(deliveries, deliveries / "first")["queue"][0]["findings"][0]["evidence_changed_for"] == ["call"]
    record(serve(deliveries, deliveries / "first"), FIND, "yes")
    assert not queue(deliveries, deliveries / "first")["queue"]


def test_what_has_to_be_judged_again_comes_first_and_is_not_cut_off(tmp_path):
    first = tmp_path / "first"
    first.mkdir()
    found = {f"GHSA-high-{n:04}": ("HIGH", ["globber"]) for n in range(25)} | {f"GHSA-low-{n:04}": ("LOW", ["globber"]) for n in range(30)}
    arguments = npm_scan(first, found, {"globber": False})
    fill(first / "app", USES)
    assert cli.main(arguments) == 0
    service, scan_id = serve(tmp_path, first)
    low = [vuln for vuln in found if "low" in vuln]
    service.record_review(scan_id, low, GLOB, "call", "no", "why", [{"absent": "bundler"}])
    (first / "app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    entry = service.review_queue(scan_id)["queue"][0]
    assert [f["id"] for f in entry["findings"]] == low and entry["findings_not_shown"] == 25


# ---- everybody who reads it sees that it is not confirmed ------------------------------------------------------

@pytest.mark.parametrize("access", ["none", "library", "masked", "full"])
def test_that_it_is_not_confirmed_is_seen_at_every_access(deliveries, access, capsys):
    (deliveries / "first/out/project-files.json").unlink()
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    record(serve(deliveries, deliveries / "first"), FIND, "yes")
    service, scan_id = serve(deliveries, deliveries / "first", access=access)
    told = service.list_reviews(scan_id)["reviews"]
    assert [review["evidence"][0]["unconfirmed"] for review in told] == [True, True]
    assert cli.main(["reviews", str(deliveries / "first/out"), "--root", str(deliveries / "first"), "-o", str(deliveries / "table")]) == 0
    assert "1 of the latest answers cites files of the project that are not known to be those that were scanned" in capsys.readouterr().out
    table = (deliveries / "table/reviews.csv").read_text("utf-8-sig")
    rows = list(csv.DictReader(table.splitlines()))
    assert [row["cites unconfirmed files"] for row in rows] == ["yes", "yes"] and str(deliveries) not in table


def test_a_review_of_an_older_version_is_not_confirmed(deliveries):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    path = deliveries / "first/out/reviews.json"
    held = json.loads(path.read_text("utf-8"))
    review = held["reviews"][0]
    del review["basis"]["evidence"][0]["as_scanned"], review["basis"]["sum"]
    review["basis"]["sum"] = basis._sum(review, review["basis"])
    path.write_text(json.dumps(held), "utf-8")
    told = listed(deliveries, deliveries / "first")["reviews"][0]
    assert told["evidence_now"] == "not_checkable" and told["evidence"][0]["unconfirmed"] is True


def test_the_command_line_compares_as_the_server_does(deliveries, capsys):
    record(serve(deliveries, deliveries / "first"), {"absent": "bundler"})
    for root, state in (("first", "1 unchanged"), ("second", "1 not checkable")):
        assert cli.main(["reviews", str(deliveries / "first/out"), "--root", str(deliveries / root)]) == 0
        assert f"what the latest answers cite: {state}" in capsys.readouterr().out
    (deliveries / "first/app/src/later.js").write_text("import 'bundler'\n", "utf-8")
    assert cli.main(["reviews", str(deliveries / "first/out"), "--root", str(deliveries / "first")]) == 0
    assert "what the latest answers cite: 1 changed" in capsys.readouterr().out


# ---- shortcuts that must not change what is found ----------------------------------------------------------------

def test_many_names_are_found_as_each_by_itself(tmp_path):
    texts = ["import a from '@scope/name.js'", "require('foo-bar/lib')", "x.$emit(größe, naïve)", "_private = snake_case + CamelCase",
             "lodash.merge(foo_bar)", "caf\u00e9s cafe", "a.b.c;d", "\ufeffstart"]
    (tmp_path / "app").mkdir()
    for number, text in enumerate(texts):
        (tmp_path / "app" / f"f{number}.js").write_text(text, "utf-8")
    names = ["@scope/name", "@scope/name.js", "scope", "name", "foo-bar", "foo", "bar", "foo_bar", "$emit", "emit", "größe", "gr", "naïve", "na",
             "_private", "private", "snake_case", "snake", "CamelCase", "Camel", "lodash.merge", "lodash", "merge", "café", "caf", "cafe",
             "cafés", "a.b", "a.b.c", "c;d", "start", "missing", "scope/name", "lib", "foo-bar/lib"]
    result = {"inputs": [{"name": "app", "type": "directory"}], "components": [{"locations": ["app/f0.js"]}]}

    def found(asked):
        project = evidence.Project(result, (tmp_path,))
        project.expect(asked, ())
        return {name for name in asked if name in project.occurring({name}, (), None, "npm")[0]}

    together = found(names)
    assert len(names) > 25 and together == {name for name in names if found([name])}
    assert {"@scope/name", "foo-bar", "größe", "lodash.merge", "café", "a.b.c"} & together and "missing" not in together


@pytest.mark.parametrize("can_be_asked", [True, False])
def test_reading_ahead_passes_on_what_there_is(tmp_path, monkeypatch, can_be_asked):
    if not can_be_asked:
        monkeypatch.delattr(os, "posix_fadvise", raising=False)
    monkeypatch.setattr(scanned_files, "FILES_AHEAD", 3)
    for number in range(8):
        (tmp_path / f"f{number}.js").write_text(str(number), "utf-8")
    found = list(scanned_files.walk(tmp_path, Counter()))
    (tmp_path / "f4.js").unlink()
    found.append((("closed",), tmp_path / "closed", None))
    assert len(found) == 9 and list(scanned_files.read_ahead(iter(found), {tmp_path / "f1.js"})) == found
