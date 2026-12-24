"""Two scans compared: what a new delivery fixed, what it left and what it brought."""
import csv
import json

import pytest

from binwitness import cli
from binwitness.comparison import compare_results, render

from test_cli import npm_scan


def result(components, findings=(), finished="2026-06-01T00:00:00+00:00", unidentified=(), incomplete=None, **options):
    """A scan result: ``components`` as "npm:name@version" (a "?" after it: its vulnerabilities were not checked),
    ``findings`` as (id, severity, [components], {field: value})."""
    listed = []
    for text in components:
        name, version = text.rstrip("?").removeprefix("npm:").rsplit("@", 1)
        listed.append({"purl": f"pkg:npm/{name}@{version}", "ecosystem": "npm", "name": name, "version": version,
                       "scope": "runtime", "files": [], "locations": [f"{name}-{version}.tgz"],
                       "vulnerabilities_checked": not text.endswith("?")})
    table = {}
    for id_, severity, affected, *more in findings:
        table[id_] = {"id": id_, "aliases": [], "osv_ids": [id_], "severity": severity, "summary": f"flaw {id_}",
                      "published": "2026-01-01T00:00:00Z", "malicious": False, "kev_date_added": None, "dev_only": False,
                      "affects": {"pkg:npm/" + a.removeprefix("npm:"): {"fixed": []} for a in affected},
                      **(more[0] if more else {})}
    return {"tool": {"name": "binwitness", "version": "1.5.0"}, "finished": finished,
            "inputs": [{"name": "release", "type": "directory"}],
            "options": {"vulnerabilities": True, "exclude": [], "offline": False, "lookup": "auto", **options},
            "summary": {"incomplete": incomplete or {}}, "components": listed, "vulnerabilities": table,
            "unidentified": [{"filename": name} for name in unidentified], "warnings": []}


def told(old, new):
    return {(f["id"], f["package"]): (f["status"], f["reason"]) for f in compare_results(old, new)["findings"]}


def test_a_finding_gone_with_its_version_or_its_component_is_fixed():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"]), ("CVE-2026-2", "LOW", ["npm:b@1.0.0"])])
    new = result(["npm:a@1.1.0"])
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed"), ("CVE-2026-2", "b"): ("fixed", "component-removed")}
    first, _ = compare_results(old, new)["findings"]
    assert (first["old_versions"], first["new_versions"]) == (["1.0.0"], ["1.1.0"])


def test_a_finding_still_there_tells_an_upgrade_that_fell_short_from_none():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.0"])])
    new = result(["npm:a@1.0.0", "npm:b@1.0.5"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.5"])])
    assert told(old, new) == {("CVE-2026-1", "a"): ("remaining", "same-version"),
                              ("CVE-2026-1", "b"): ("remaining", "still-affected-at-new-version")}


def test_several_versions_of_a_package_are_told_apart_in_the_summary():
    old = result(["npm:a@1.0.0", "npm:a@1.1.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:a@1.1.0"])])
    new = result(["npm:a@1.2.0", "npm:a@1.3.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.2.0", "npm:a@1.3.0"])])
    assert "a 1.0.0, 1.1.0 -> 1.2.0, 1.3.0\n" in render(compare_results(old, new)) + "\n"


def test_one_of_two_affected_versions_gone_is_not_fixed():
    old = result(["npm:a@1.0.0", "npm:a@2.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:a@2.0.0"])])
    new = result(["npm:a@2.0.0", "npm:a@3.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@2.0.0"])])
    compared, = compare_results(old, new)["findings"]
    assert (compared["status"], compared["reason"]) == ("remaining", "same-version")
    assert (compared["old_versions"], compared["new_versions"]) == (["1.0.0", "2.0.0"], ["2.0.0"])


def test_a_finding_gone_while_its_version_stays_is_not_called_fixed():
    # The advisory was withdrawn or corrected, or the scans read different data: the delivery changed nothing.
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    assert told(old, result(["npm:a@1.0.0"])) == {("CVE-2026-1", "a"): ("no-longer-reported", "same-version")}
    # The version that had it is still there beside a newer one.
    assert told(old, result(["npm:a@1.0.0", "npm:a@2.0.0"])) == {("CVE-2026-1", "a"): ("no-longer-reported", "same-version")}


def test_what_the_new_scan_did_not_check_is_not_called_fixed():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"]), ("CVE-2026-2", "HIGH", ["npm:b@1.0.0"])])
    assert told(old, result(["npm:a@1.1.0?", "npm:b@1.1.0"])) == {
        ("CVE-2026-1", "a"): ("unconfirmed", "not-checked"), ("CVE-2026-2", "b"): ("fixed", "version-changed")}
    # Neither is it the advisories that changed when they were not asked.
    assert told(old, result(["npm:a@1.0.0?", "npm:b@1.1.0"]))["CVE-2026-1", "a"] == ("unconfirmed", "not-checked")
    # A component that is gone may be one of the files the new scan could not look up.
    assert told(old, result(["npm:b@1.1.0"], incomplete={"jars_not_looked_up": 2})) == {
        ("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up"), ("CVE-2026-2", "b"): ("fixed", "version-changed")}


def test_a_component_whose_jar_is_there_unidentified_is_not_called_removed():
    # Rebuilt without its coordinates, the library is still delivered.
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    old["components"][0]["files"] = [{"sha1": "0" * 40, "locations": ["app.war!/WEB-INF/lib/a-1.0.0.jar"]}]
    assert told(old, result([], unidentified=["a-1.0.0.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}
    assert told(old, result([], unidentified=["a.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}
    assert told(old, result([], unidentified=["other.jar"])) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}
    # A library inside another's jar has no file of its own.
    old["components"][0].update(files=[], locations=["app.war!/WEB-INF/lib/host-2.0.jar"])
    assert told(old, result([], unidentified=["host-2.1.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}


def python(document):
    """The same result with Python packages for npm's."""
    return json.loads(json.dumps(document).replace("pkg:npm/", "pkg:pypi/").replace('"npm"', '"pypi"'))


def test_a_component_the_new_delivery_names_without_a_version_is_not_called_removed():
    old = result(["npm:a-b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a-b@1.0.0"])])
    new = result([])
    new["unpinned_requirements"] = [{"file": "requirements.txt", "requirements": ["A_b[x]>=1.0", "c"]}]
    assert told(python(old), python(new)) == {("CVE-2026-1", "a-b"): ("unconfirmed", "version-not-stated")}
    assert told(old, new) == {("CVE-2026-1", "a-b"): ("fixed", "component-removed")}
    new = result([])
    new["scripts_without_version"] = [{"package": "a-b", "locations": ["static/a-b.js"]}]
    assert told(old, new) == {("CVE-2026-1", "a-b"): ("unconfirmed", "version-not-stated")}


def test_a_component_gone_with_a_file_that_was_not_read_is_not_called_removed():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    assert told(old, result([], incomplete={"lockfiles_not_read": 1})) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    # A project that states its versions nowhere any more: what it installs is not known.
    new = result([])
    new["not_covered"] = {"Python": ["app/pyproject.toml"]}
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


@pytest.mark.parametrize("ecosystem, kind, at", [("npm", "npm", "web/package.json"), ("maven", "Java", "api/pom.xml")])
def test_a_component_gone_with_the_build_or_the_lock_file_of_its_project_is_not_called_removed(ecosystem, kind, at):
    old, new = (json.loads(json.dumps(document).replace("pkg:npm/", f"pkg:{ecosystem}/").replace('"npm"', f'"{ecosystem}"'))
                for document in (result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result([])))
    new["not_covered"] = {kind: [at]}
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    old["not_covered"] = {kind: [at]}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


def retest(old_at, new_at, covered="release/web/package-lock.json", inputs=(("release",), ("release",))):
    """What is said of a component that is gone, and the notes: ``old_at`` and ``new_at`` are the projects not covered,
    ``covered`` is where the old scan found the component, ``inputs`` are the names of what was scanned."""
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result([])
    old["components"][0]["locations"] = [covered]
    for document, found_at, names in ((old, old_at, inputs[0]), (new, new_at, inputs[1])):
        document["not_covered"] = {"npm": found_at} if found_at else {}
        document["inputs"] = [{"name": name, "type": "directory"} for name in names]
    compared = compare_results(old, new)
    return compared["findings"][0]["reason"], compared["notes"]


GONE, NOT_KNOWN = "component-removed", "files-not-looked-up"


@pytest.mark.parametrize("old_at, new_at, reason", [
    # One project got its lock file, another lost it: as many as before, and not the same.
    (["release/admin/package.json"], ["release/web/package.json"], NOT_KNOWN),
    (["release/admin/package.json", "release/docs/package.json"], ["release/web/package.json"], NOT_KNOWN),
    (["release/admin/package.json", "release/docs/package.json"], ["release/docs/package.json"], GONE),
    (["release/package.json"], ["release/package.json"], GONE), (["release/admin/package.json"], [], GONE)])
def test_another_project_without_its_lock_file_is_not_taken_for_the_one_before(old_at, new_at, reason):
    assert retest(old_at, new_at)[0] == reason


@pytest.mark.parametrize("old_at, new_at, inputs", [
    ("shop-1.0/admin/package.json", "shop-1.1/admin/package.json", (["shop-1.0"], ["shop-1.1"])),
    ("first/admin/package.json", "retest/admin/package.json", (["first"], ["retest"])),
    ("first/admin/package.json", "shop.zip!/admin/package.json", (["first"], ["shop.zip"])),
    ("package.json", "package.json", (["package.json"], ["package.json"])),
    ("a/shop-1.0/admin/package.json", "a/shop-1.1.2/admin/package.json", (["a"], ["a"])),
    ("a/shop-1.0-src.zip!/package.json", "a/shop-1.1-src.tar.gz!/package.json", (["a"], ["a"])),
    ("a/shop.zip!/shop-v1/package.json", "a/shop-2.zip!/shop-v2/package.json", (["a"], ["a"])),
    ("a/1.0/package.json", "a/v1.1/package.json", (["a"], ["a"])),
    ("a/20260101/package.json", "a/20260301/package.json", (["a"], ["a"])),
    ("a/源码20260101/package.json", "a/源码20260301/package.json", (["a"], ["a"])),
    ("a/me-shop-1a2b3c4/package.json", "a/me-shop-f00ba47/package.json", (["a"], ["a"])),
    ("a/me-shop-1a2b3c4.zip!/package.json", "a/me-shop-f00ba47.zip!/package.json", (["a"], ["a"])),
    ("i.tar!/<me/shop:1.0-1a2b3c4>/package.json", "i.tar!/<me/shop:1.1-f00ba47>/package.json", (["i.tar"], ["i.tar"])),
    ("i.tar!/<shop:sha-a1b2c3d>/package.json", "i.tar!/<shop:sha-f00ba47>/package.json", (["i.tar"], ["i.tar"])),
    ("a/a1b2c3d/package.json", "a/f00ba47/package.json", (["a"], ["a"])),
    ("a/shop-1.0-5-g1a2b3c4/package.json", "a/shop-1.0-12-gf00ba47/package.json", (["a"], ["a"])),
    ("a/shop-1.0.0-SNAPSHOT/package.json", "a/shop-1.0.0/package.json", (["a"], ["a"])),
    ("a/shop-1.0.0-rc.1/package.json", "a/shop-1.0.0.RELEASE/package.json", (["a"], ["a"])),
    ("a/1.0.0rc1/package.json", "a/2.0.0/package.json", (["a"], ["a"])),
    ("a/2025-12-31/package.json", "a/2026-01-01/package.json", (["a"], ["a"])),
    ("a/源码2025-12-31/package.json", "a/源码2026-01-01/package.json", (["a"], ["a"])),
    ("a/shop-1.0.7z!/package.json", "a/shop.7z!/package.json", (["a"], ["a"])),
    # Unpacked the one time, as the archive with its folder in it the other.
    ("shop-1.0/x/admin/package.json", "shop-1.1.tar.gz!/shop-1.1/x/admin/package.json", (["shop-1.0"], ["shop-1.1.tar.gz"])),
    ("shop-1.0.zip!/shop-1.0/x/admin/package.json", "shop/x/admin/package.json", (["shop-1.0.zip"], ["shop"])),
    ("i.tar!/<me/shop:1.0>/srv/package.json", "i.tar!/<me/shop:2.0>/srv/package.json", (["i.tar"], ["i.tar"])),
    ("a/Shop-V1/package.json", "a/Shop-V2/package.json", (["a"], ["a"])),
    ("api/package.json", "api/package.json", (["api", "web"], ["web", "api"])),
    ("web-1.0/package.json", "web-1.1/package.json", (["web-1.0", "api-1.0"], ["web-1.1", "api-1.1"]))])
def test_a_project_in_a_folder_named_for_the_version_is_the_same_one(old_at, new_at, inputs):
    assert retest([old_at], [new_at], old_at.replace("package.json", "lib/package-lock.json"), inputs) == (GONE, [])


@pytest.mark.parametrize("old_at, new_at, covered, inputs", [
    # Folders that differ in a number only, the other of which had its lock file.
    ("a/test-1/package.json", "a/test-2/package.json", "a/test-2/package-lock.json", (["a"], ["a"])),
    ("a/shop-1.0-api/package.json", "a/shop-1.1-web/package.json", "a/shop-1.0-web/package-lock.json", (["a"], ["a"])),
    ("a/2anki/package.json", "a/3rdparty/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/module1/package.json", "a/module2/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/shop-defaced/package.json", "a/shop-effaced/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/com.shop.admin/package.json", "a/com.shop.web/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    # The same below a folder that is itself named for the version.
    ("a/shop-1.0/test-1/package.json", "a/shop-1.1/test-2/package.json", "a/shop-1.0/test-2/package-lock.json", (["a"], ["a"])),
    ("a/app-1.0.admin/package.json", "a/app-1.1.web/package.json", "a/app-1.0.web/package-lock.json", (["a"], ["a"])),
    ("a/svc-v1auth/package.json", "a/svc-v2pay/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/com.shop.jar!/package.json", "a/com.pay.jar!/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    # Not a folder around everything: the project at the top was there before.
    ("a/package.json", "a/web/package.json", "a/web/package-lock.json", (["a"], ["a"])),
    # Several inputs are told apart by their names.
    ("api/package.json", "web/package.json", "web/package-lock.json", (["api", "web"], ["api", "web"]))])
def test_projects_whose_folders_look_alike_are_told_apart(old_at, new_at, covered, inputs):
    assert retest([old_at], [new_at], covered, inputs)[0] == NOT_KNOWN


def test_one_project_before_does_not_stand_for_two_of_another_version():
    reason, notes = retest(["a/shop-1/package.json"], ["a/shop-2/package.json", "a/shop-3/package.json"],
                           "a/x/package-lock.json", (["a"], ["a"]))
    assert reason == NOT_KNOWN and "npm: a/shop-2/package.json, a/shop-3/package.json;" in notes[0]
    # Nor is it known which of two before became the one there is.
    for one, two in ((1, 2), (2, 1)):
        assert retest([f"a/shop-{one}/package.json"], ["a/shop-3/package.json"], f"a/shop-{two}/package-lock.json",
                      (["a"], ["a"]))[0] == NOT_KNOWN
    # Unless the other is still there.
    assert retest(["a/shop-1/package.json", "a/shop-2/package.json"], ["a/shop-1/package.json", "a/shop-3/package.json"],
                  "a/x/package-lock.json", (["a"], ["a"])) == (GONE, [])
    # The one before is still there: the other is new beside it.
    _, notes = retest(["a/shop-1/package.json"], ["a/shop-1/package.json", "a/shop-2/package.json"], "a/x/package-lock.json",
                      (["a"], ["a"]))
    assert "npm: a/shop-2/package.json;" in notes[0] and len(notes) == 1


@pytest.mark.parametrize("top", ["shop-{}/", "<me/shop:{}>/"])
def test_folders_with_numbers_are_told_apart_below_one_that_was_renamed(top):
    old, new = (result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:b@1.0.0"]))
    for document, version, without, with_lock in ((old, "1.0", 1, 2), (new, "1.1", 2, 1)):
        document["inputs"][0]["name"] = f"app-{version}.zip"
        below = f"app-{version}.zip!/{top.format(version)}worker-"
        document["not_covered"] = {"npm": [f"{below}{without}/package.json"]}
        document["components"][0]["locations"] = [f"{below}{with_lock}/package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "files-not-looked-up")
    assert ["worker-2/package.json;" in note for note in compare_results(old, new)["notes"]] == [True, False]


def test_a_name_with_a_long_number_takes_no_time():
    name = "shop-1-rc" + "1" * 200 + "z"
    assert retest([f"a/{name}/package.json"], [f"a/{name}y/package.json"], "a/x/package-lock.json", (["a"], ["a"]))[0] == NOT_KNOWN


def test_a_folder_still_there_was_not_renamed():
    old, new = (result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:b@1.0.0"]))
    old["components"][0]["locations"] = ["release/x/package-lock.json"]
    old["not_covered"], new["not_covered"] = {"npm": ["release/test-1/package.json"]}, {"npm": ["release/test-2/package.json"]}
    assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")
    new["components"][0]["locations"] = ["release/test-1/ui/package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "files-not-looked-up")


def test_a_project_not_covered_as_before_is_one_whatever_file_names_it():
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result([])
    old["not_covered"] = {"Python": ["release/setup.py"]}
    new["not_covered"] = {"Python": ["release/pyproject.toml", "release/setup.py"]}
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}
    old["not_covered"] = {"Python": ["release/shop-1/setup.py"]}
    new["not_covered"] = {"Python": ["release/shop-2/pyproject.toml", "release/shop-2/setup.py"]}
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


def upgraded(old_at, new_at, lost, kind="npm", beside=((), ()), inputs=("release", "release"), lost_kind=None):
    """What is said of a component that the new scan found at another version, in the places ``new_at``. ``old_at`` is
    where the versions with the finding were, ``beside`` is where either scan found another component, ``lost`` are the
    projects that the new scan did not cover."""
    versions = [f"npm:a@1.{n}.0" for n in range(len(old_at))]
    old = result([*versions, "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", versions)])
    new = result(["npm:a@2.0.0", "npm:b@1.0.0"])
    for document, name, places in ((old, inputs[0], [*([at] for at in old_at), beside[0]]), (new, inputs[1], [new_at, beside[1]])):
        document["inputs"][0]["name"] = name
        for item, found_at in zip(document["components"], places, strict=True):
            item["ecosystem"] = {"npm": "npm", "Java": "maven", "Python": "pypi"}[kind]
            item["locations"] = [f"{name}/{at}" for at in found_at]
    new["not_covered"] = {lost_kind or kind: [f"{inputs[1]}/{at}" for at in lost]} if lost else {}
    return told(old, new)["CVE-2026-1", "a"][1]


WEB, API = "web/package-lock.json", "api/package-lock.json"
JAR = "app/target/app.jar!/BOOT-INF/lib/a-1.0.0.jar"
ENVIRONMENT = "venv/lib/python3.12/site-packages/"


@pytest.mark.parametrize("old_at, new_at, lost, more", [
    ([WEB], [API], ["web/package.json"], {}), ([API, WEB], [API], ["web/package.json"], {}),
    ([WEB, API], [API], ["web/package.json"], {}),
    ([WEB], [API], ["web/package.json"], {"inputs": ("first", "retest")}),
    (["shop-1.0/" + WEB], ["shop-1.1/" + API], ["shop-1.1/web/package.json"], {}),
    # Something else of the project is seen, not what its lock file had.
    ([WEB], [API, "web/node_modules/a/package.json"], ["web/package.json"], {}),
    (["shop-1.0/" + WEB], ["shop-1.1/web/node_modules/a/package.json"], ["shop-1.1/web/package.json"], {}),
    (["web/node_modules/a/package.json"], [API], ["web/package.json"], {}),
    # One lock file for the projects below it, and a script beside it, which does not speak for it.
    (["yarn.lock"], [API], ["packages/one/package.json"], {}),
    (["yarn.lock"], [API, "a.js", "A.JS"], ["packages/one/package.json"], {}),
    (["yarn.lock"], [API], ["packages/one/package.json"], {"beside": (["packages/one/b.js"], [])}),
    # The project may be the one before at another place.
    ([WEB], [API], ["frontend/package.json"], {}), ([WEB], [API], ["web/app/package.json"], {}),
    (["web/app/package-lock.json"], [API], ["web/package.json"], {"beside": (["web/b.js"], ["web/b.js"])}),
    ([JAR], ["other/target/other.jar!/BOOT-INF/lib/a-2.0.0.jar"], ["app/pom.xml"], {"kind": "Java", "beside": (["app/b.jar"], [])}),
    # Projects below that had the versions of a lock file above them, which is still there without the package.
    (["yarn.lock"], [API], ["packages/web/package.json"], {"beside": (["yarn.lock"], ["yarn.lock"])}),
    (["node_modules/a/package.json"], [API], ["docs/package.json"], {"beside": ([], ["node_modules/b/package.json"])}),
    (["web/yarn.lock"], [API], ["web/packages/one/package.json"], {"beside": (["web/yarn.lock"], ["web/yarn.lock"])}),
    # What a Java project's build made can be anywhere, whatever else its folder has.
    (["deploy/app.jar!/BOOT-INF/lib/a-1.0.0.jar"], ["api/target/api.jar!/BOOT-INF/lib/a-2.0.0.jar"], ["src/app/pom.xml"],
     {"kind": "Java", "beside": (["src/app/tools/b.jar"], ["src/app/tools/b.jar"])}),
    # Libraries unpacked into a jar are in that jar, not in what else is in its folder.
    (["dist/web.jar"], ["dist/api.jar"], ["web/pom.xml"], {"kind": "Java", "beside": (["dist/web.jar"], ["dist/api.jar"])}),
    (["web/requirements.txt"], ["api/requirements.txt"], ["web/pyproject.toml"], {"kind": "Python"})])
def test_another_version_elsewhere_does_not_speak_for_a_project_that_is_not_covered(old_at, new_at, lost, more):
    assert upgraded(old_at, new_at, lost, **more) == NOT_KNOWN


@pytest.mark.parametrize("old_at, new_at, lost, more", [
    ([WEB], [WEB], [], {}), ([WEB], [API], [], {}), ([WEB], [API], ["web/setup.py"], {"lost_kind": "Python"}),
    ([WEB], [WEB], ["docs/package.json"], {}), ([WEB], ["web/pnpm-lock.yaml"], ["docs/package.json"], {}),
    ([WEB], [WEB], ["docs/package.json"], {"inputs": ("first", "retest")}),
    (["shop-1.0/" + WEB], ["shop-1.1/" + WEB], ["shop-1.1/docs/package.json"], {}),
    (["yarn.lock"], ["yarn.lock"], ["packages/new/package.json"], {}), (["a.js"], ["a.js"], ["web/package.json"], {}),
    # It is not in the project any more, which the new scan covers.
    ([WEB], [API], ["docs/package.json"], {"beside": ([], [WEB])}),
    (["web/node_modules/b/node_modules/a/package.json"], ["web/node_modules/a/package.json"], ["docs/package.json"], {}),
    (["node_modules/a/package.json"], [API, "node_modules/b/node_modules/a/package.json"], ["docs/package.json"], {}),
    ([ENVIRONMENT + "a-1.0.0.dist-info/METADATA"], ["api/uv.lock"], ["docs/setup.py"],
     {"kind": "Python", "beside": ([], [ENVIRONMENT + "b-1.0.0.egg-info"])}),
    (["usr/lib/python3/dist-packages/a/METADATA"], ["api/uv.lock"], ["docs/setup.py"],
     {"kind": "Python", "beside": ([], ["usr/lib/python3/dist-packages/b/METADATA"])}),
    ([JAR], [JAR.replace("1.0.0", "2.0.0")], ["source/pom.xml"], {"kind": "Java"}),
    (["dist/web-1.0.jar"], ["api/api.jar"], ["source/pom.xml"], {"kind": "Java", "beside": (["dist/web-1.0.jar"], ["dist/web-1.1.jar"])}),
    # A library that is a file by itself is gone from the folder of the others.
    (["lib/a-1.0.0.jar"], ["api/lib/a-2.0.0.jar"], ["lib/source/pom.xml"], {"kind": "Java", "beside": (["lib/b.jar"], ["lib/b.jar"])}),
    (["a.js"], ["web/a.js"], ["web/app/package.json"], {"beside": (["b.js"], ["b.js"])}),
    # The project was deleted; the one that came without its lock file was there beside it.
    ([WEB], [API], ["docs/package.json"], {"beside": (["docs/package-lock.json"], [])})])
def test_an_upgrade_that_the_new_scan_shows_is_fixed_whatever_else_is_not_covered(old_at, new_at, lost, more):
    assert upgraded(old_at, new_at, lost, **more) == "version-changed"


def test_projects_covered_by_one_of_the_scans_only_are_named():
    _, notes = retest(["release/admin/package.json", "release/docs/package.json"],
                      ["release/docs/package.json", "release/web/package.json"])
    assert [note for note in notes if "cover" in note] == [
        "not covered by the new scan, and not named as such by the old one: npm: release/web/package.json; what they ask "
        "for is not in the new result, so a component of theirs that is gone may still be there",
        "not covered by the old scan, and not named as such by the new one: npm: release/admin/package.json; what the "
        "new scan finds there may have been there before"]
    assert retest(["release/admin/package.json"], ["release/admin/package.json"])[1] == []
    old, new = result([]), result([])
    new["not_covered"] = {"Python": ["release/a/pyproject.toml", "release/a/setup.py"]}
    assert "Python: release/a/pyproject.toml; " in compare_results(old, new)["notes"][0]
    # One of several folders is not a folder around everything.
    assert "npm: a/copy/admin/package.json, a/other/package.json; " in retest(
        ["a/admin/package.json"], ["a/copy/admin/package.json", "a/other/package.json"], "a/x/package-lock.json",
        (["a"], ["a"]))[1][0]


def test_a_note_names_the_first_projects_of_every_ecosystem():
    old, new = result([]), result([])
    new["not_covered"] = {"Go": ["release/go.mod"], "npm": [f"release/{n}/package.json" for n in "abcde"]}
    note, = compare_results(old, new)["notes"]
    assert "Go: release/go.mod; npm: release/a/package.json, release/b/package.json, release/c/package.json and 2 more; " in note


@pytest.mark.parametrize("before, after, reason", [
    ({}, {"exclude": ["*/lib/*"]}, "scanned-differently"), ({"scan_js": True}, {"scan_js": False}, "scanned-differently"),
    ({}, {"first_party_npm": ["a"]}, "scanned-differently"), ({}, {"first_party_groups": ["a"]}, "component-removed"),
    ({"exclude": ["*/lib/*"]}, {}, "component-removed"), ({"exclude": ["*/lib/*"]}, {"exclude": ["*/lib/*"]}, "component-removed")])
def test_a_component_the_new_scan_was_told_to_leave_out_is_not_called_removed(before, after, reason):
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], **before)
    (status, told_reason), = told(old, result([], **after)).values()
    assert told_reason == reason and status == ("fixed" if reason == "component-removed" else "unconfirmed")


def test_a_version_written_another_way_is_no_change_of_the_component():
    old = python(result(["npm:a@0.14", "npm:b@2.0.1+cu117", "npm:c@1.0"]))
    new = python(result(["npm:a@0.14.0", "npm:b@2.0.1+cu118", "npm:c@1.1"]))
    assert [c["package"] for c in compare_results(old, new)["components"]["changed"]] == ["b", "c"]
    # npm has one way to write a version.
    assert [c["package"] for c in compare_results(result(["npm:a@1.0.0"]), result(["npm:a@1.0.0+1"]))[
        "components"]["changed"]] == ["a"]


def test_two_spellings_of_a_version_are_one():
    old = python(result(["npm:a@3.2.0"], [("CVE-2026-1", "HIGH", ["npm:a@3.2.0"])]))
    assert told(old, python(result(["npm:a@3.2"]))) == {("CVE-2026-1", "a"): ("no-longer-reported", "same-version")}
    new = python(result(["npm:a@3.2"], [("CVE-2026-1", "HIGH", ["npm:a@3.2"]), ("CVE-2026-2", "HIGH", ["npm:a@3.2"])]))
    assert told(old, new) == {("CVE-2026-1", "a"): ("remaining", "same-version"),
                              ("CVE-2026-2", "a"): ("new", "advisory-data-changed")}


def test_a_new_finding_says_whether_the_delivery_or_the_advisories_brought_it():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0", "npm:c@1.0.0", "npm:d@1.0.0?"])
    new = result(["npm:a@1.0.0", "npm:b@2.0.0", "npm:c@1.0.0", "npm:d@1.0.0", "npm:e@1.0.0"], [
        ("CVE-2026-1", "HIGH", ["npm:a@1.0.0"], {"published": "2026-07-01T00:00:00Z"}),
        ("CVE-2026-2", "HIGH", ["npm:b@2.0.0"]), ("CVE-2026-3", "HIGH", ["npm:c@1.0.0"]),
        ("CVE-2026-4", "HIGH", ["npm:d@1.0.0"]), ("CVE-2026-5", "HIGH", ["npm:e@1.0.0"])], finished="2026-08-01T00:00:00+00:00")
    assert told(old, new) == {
        ("CVE-2026-1", "a"): ("new", "published-since"), ("CVE-2026-2", "b"): ("new", "version-changed"),
        ("CVE-2026-3", "c"): ("new", "advisory-data-changed"), ("CVE-2026-4", "d"): ("new", "not-checked-before"),
        ("CVE-2026-5", "e"): ("new", "new-component")}


def test_an_advisory_given_its_cve_since_is_the_same_finding():
    old = result(["npm:a@1.0.0"], [("GHSA-aaaa-bbbb-cccc", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:a@1.0.0"], [("CVE-2026-1", "CRITICAL", ["npm:a@1.0.0"], {"aliases": ["GHSA-aaaa-bbbb-cccc"]})])
    compared, = compare_results(old, new)["findings"]
    assert (compared["id"], compared["severity"], compared["status"]) == ("CVE-2026-1", "CRITICAL", "remaining")
    # Two advisories that turned out to be one, each of another version.
    old = result(["npm:a@1.0.0", "npm:a@2.0.0"], [("GHSA-aaaa-bbbb-cccc", "HIGH", ["npm:a@1.0.0"]), ("PYSEC-1", "HIGH", ["npm:a@2.0.0"])])
    new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"], {"aliases": ["GHSA-aaaa-bbbb-cccc", "PYSEC-1"]})])
    compared, = compare_results(old, new)["findings"]
    assert (compared["reason"], compared["old_versions"]) == ("same-version", ["1.0.0", "2.0.0"])


def test_results_of_earlier_versions_tell_development_dependencies_by_their_scope():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    del old["vulnerabilities"]["CVE-2026-1"]["dev_only"]
    old["components"][0]["scope"] = "dev"
    compared, = compare_results(old, result([]))["findings"]
    assert compared["dev_only"] is True


def test_the_same_vulnerability_under_another_package_is_pointed_out():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:a-next@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a-next@1.0.0"])])
    found = {f["package"]: f for f in compare_results(old, new)["findings"]}
    assert (found["a"]["status"], found["a"]["same_vulnerability_in"]) == ("fixed", ["pkg:npm/a-next@1.0.0"])
    assert (found["a-next"]["status"], found["a-next"]["same_vulnerability_in"]) == ("new", [])
    assert "1 of them still in the delivery in another package" in render(compare_results(old, new))
    assert "in another package" not in render(compare_results(old, result([])))


def test_scans_run_differently_are_said_to_be():
    old, new = result(["npm:a@1.0.0"]), result(["npm:a@1.0.0"], exclude=["*/lib/*"])
    assert any("exclude" in note for note in compare_results(old, new)["notes"])
    assert any("offline" in note for note in compare_results(old, result(["npm:a@1.0.0"], offline=True))["notes"])
    assert compare_results(old, old)["notes"] == []


def test_a_scan_without_the_vulnerability_lookup_is_refused():
    with pytest.raises(ValueError, match="--no-vulns"):
        compare_results(result([]), result([], vulnerabilities=False))


def test_the_command_reads_two_results_and_writes_both_tables(tmp_path, capsys):
    folders = []
    for name, records, packages in (
            ("first", {"GHSA-a": ("CRITICAL", ["server"]), "GHSA-b": ("LOW", ["left"])}, {"server": False, "left": False}),
            ("second", {"GHSA-a": ("CRITICAL", ["server"]), "GHSA-c": ("HIGH", ["fresh"])}, {"server": False, "fresh": False})):
        (tmp_path / name).mkdir()
        assert cli.main(npm_scan(tmp_path / name, records, packages)) == 0
        folders.append(tmp_path / name / "out")
    capsys.readouterr()
    assert cli.main(["compare", str(folders[0]), str(folders[1] / "binwitness.json"), "-o", str(tmp_path / "compared")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line for line in lines if line.startswith("fixed")] == ["fixed        1: low 1 (component removed 1)"]
    assert [line for line in lines if line.startswith("remaining")] == ["remaining    1: critical 1 (same version 1)"]
    assert [line for line in lines if line.startswith("new")][-1] == "new          1: high 1 (new component 1)"
    assert "  critical GHSA-a               server 1.0.0" in lines
    written = json.loads((tmp_path / "compared" / "comparison.json").read_text("utf-8"))
    assert written["summary"]["remaining"]["total"] == 1
    with (tmp_path / "compared" / "comparison.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert {(row["status"], row["id"]) for row in csv.DictReader(handle)} == {
            ("remaining", "GHSA-a"), ("fixed", "GHSA-b"), ("new", "GHSA-c")}


@pytest.mark.parametrize("content, message", [
    ("[]", "not a binwitness result"), ('{"tool": "binwitness", "components": []}', "not a binwitness result"),
    ('{"tool": {"name": "binwitness", "version": "1.5.0"}, "components": []}', "not a binwitness result"),
    ("{", "cannot read"), (None, "not found")])
def test_a_file_that_is_no_result_is_refused(tmp_path, capsys, content, message):
    path = tmp_path / "binwitness.json"
    if content is not None:
        path.write_text(content)
    with pytest.raises(SystemExit) as stop:
        cli.main(["compare", str(path), str(path)])
    assert stop.value.code == 2 and message in capsys.readouterr().err
