"""Python packages: what each lock file, requirements file and installed package states, and what a scan makes of it."""
import json
import sys

import pytest

from binwitness import cli, pypi, upgrades, vulns
from binwitness.archive import Walker
from binwitness.crosscheck import crosscheck, load_other
from binwitness.localdb import LocalDb
from binwitness.net import Net
from binwitness.output import cyclonedx
from binwitness.scan import Options, scan
from binwitness.versions import compare, prerelease

from helpers import ScriptedTransport, make_image, make_zip
from test_cli import offline
from test_localdb import fetcher, osv_zip


def packages(filename, text):
    data = text if isinstance(text, bytes) else text.encode()
    return {(p.name, p.version): p.scope for p in pypi.parse(filename, data).packages}


# ---- versions (PEP 440) ----

def test_versions_are_ordered_as_pep_440_orders_them():
    ordered = ["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1.dev1", "1.0.post1",
               "1.0.1", "1.1", "1.10", "2023.7.22", "1!0.5"]
    for low, high in zip(ordered, ordered[1:]):
        assert compare("pypi", low, high) == -1 and compare("pypi", high, low) == 1, (low, high)


@pytest.mark.parametrize("one, other", [
    ("1.0", "1"), ("1.0.0", "1.0"), ("1.0-1", "1.0.post1"), ("1.0alpha1", "1.0a1"), ("1.0-c2", "1.0rc2"),
    ("v1.0", "1.0"), ("1.0.REV3", "1.0.post3"), ("2.0.1+cu118", "2.0.1"), ("1.0a", "1.0a0")])
def test_one_version_written_two_ways_is_the_same(one, other):
    assert compare("pypi", one, other) == 0


def test_a_prerelease_is_told_from_a_release_and_a_post_release():
    assert [prerelease("pypi", v) for v in ("1.0a1", "1.0rc1", "1.0.dev3", "1.0.post1.dev2", "1.0", "1.0.post1")] == [
        True, True, True, True, False, False]


def test_an_advisory_lists_a_version_in_another_spelling():
    record = {"id": "PYSEC-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"},
                                             "versions": ["1.0.0-1", "2.0rc1"]}]}
    assert vulns.affects(record, "pypi", "demo", "1.0.post1") and vulns.affects(record, "pypi", "demo", "2.0.0-rc.1")
    assert not vulns.affects(record, "pypi", "demo", "1.0")


# ---- requirements files ----

def test_requirements_that_pin_a_version_are_read_and_the_others_counted():
    found = pypi.parse("requirements.txt", b"""
# a comment
--index-url https://pypi.org/simple
-r base.txt
Django==3.2.1            # trailing comment
Flask_Cors[async]==4.0.0 ; python_version >= "3.8"
urllib3==1.26.5 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
exact===1.0
requests>=2.0
celery
wild==1.2.*
mixed>=1.0,==1.4
(paren)
tool @ https://example.com/tool-1.0.whl
-e git+https://github.com/example/own.git#egg=own
./local/package
""")
    assert {(p.name, p.version, p.scope) for p in found.packages} == {
        ("django", "3.2.1", "unknown"), ("flask-cors", "4.0.0", "unknown"), ("urllib3", "1.26.5", "unknown"),
        ("exact", "1.0", "unknown"), ("mixed", "1.4", "unknown"), ("tool", "1.0", "unknown")}
    assert found.left_out == [("own", None)]
    assert found.unpinned == ["requests>=2.0", "celery", "wild==1.2.*"]
    assert found.includes == ["base.txt"]


def test_requirements_as_pip_reads_them_where_they_are_written_loosely():
    # A blank after the backslash, and blanks inside the parentheses.
    found = pypi.parse("requirements.txt", b"requests==2.31.0\\ \n    --hash=sha256:aaaa\ndjango ( == 3.2.1 )\nold ( >= 3 )\n"
                                           b"-c constraints.txt\n--constraint=more.txt\n")
    assert [(p.name, p.version) for p in found.packages] == [("requests", "2.31.0"), ("django", "3.2.1")]
    assert found.unpinned == ["old ( >= 3 )"]
    # What a constraints file states is part of what gets installed: it is named when it was not read.
    assert found.includes == ["constraints.txt", "more.txt"]


def test_requirements_written_by_a_windows_shell_are_read():
    assert packages("requirements.txt", "Django==3.2.1\r\nflask==2.0.0\r\n".encode("utf-16")) == {
        ("django", "3.2.1"): "unknown", ("flask", "2.0.0"): "unknown"}
    assert packages("requirements.txt", b"\xef\xbb\xbfDjango==3.2.1\n") == {("django", "3.2.1"): "unknown"}


# ---- lock files ----

def test_poetry_lock_scopes_by_category_then_by_group():
    old = ('[[package]]\nname = "Django"\nversion = "3.2"\ncategory = "main"\n'
           '[[package]]\nname = "pytest"\nversion = "7.0"\ncategory = "dev"\n')
    middle = '[[package]]\nname = "django"\nversion = "3.2"\noptional = false\n'
    new = ('[[package]]\nname = "django"\nversion = "3.2"\ngroups = ["dev", "main"]\n'
           '[[package]]\nname = "pytest"\nversion = "7.0"\ngroups = ["dev", "test"]\n')
    assert packages("poetry.lock", old) == {("django", "3.2"): "runtime", ("pytest", "7.0"): "dev"}
    assert packages("poetry.lock", middle) == {("django", "3.2"): "unknown"}
    assert packages("poetry.lock", new) == {("django", "3.2"): "runtime", ("pytest", "7.0"): "dev"}


def test_packages_from_a_repository_or_a_folder_are_not_the_registrys_and_built_ones_are_listed():
    text = "".join(f'[[package]]\nname = "{kind}"\nversion = "1.0"\n[package.source]\ntype = "{kind}"\nurl = "x"\n'
                   for kind in ("git", "directory", "file", "url", "legacy"))
    assert packages("poetry.lock", text) == {
        ("file", "1.0"): "unknown", ("url", "1.0"): "unknown", ("legacy", "1.0"): "unknown"}


UV = """
version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "web", extra = ["fast"], marker = "python_version > '3'" },
]
[package.optional-dependencies]
extra = [{ name = "chosen" }]
[package.dev-dependencies]
dev = [{ name = "checker" }, { name = "both" }]

[[package]]
name = "web"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "both" }]
[package.optional-dependencies]
fast = [{ name = "loop" }]
slow = [{ name = "never" }]

[[package]]
name = "checker"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "split", version = "1.0", source = { registry = "https://pypi.org/simple" } }]
[[package]]
name = "both"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "split", version = "2.0", source = { registry = "https://pypi.org/simple" } }]
[[package]]
name = "split"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "split"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "chosen"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "loop"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "never"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "forked"
version = "1.0"
source = { git = "https://github.com/example/forked#abc" }
"""


def test_uv_lock_scopes_follow_the_projects_dependencies():
    assert packages("uv.lock", UV) == {
        ("web", "2.0"): "runtime", ("both", "1.0"): "runtime", ("split", "2.0"): "runtime", ("loop", "1.0"): "runtime",
        ("chosen", "1.0"): "runtime", ("checker", "1.0"): "dev", ("split", "1.0"): "dev", ("never", "1.0"): "unknown"}


def test_a_uv_lock_with_an_entry_missing_calls_nothing_a_development_dependency():
    text = UV.replace('{ name = "both" }]\n[package.optional', '{ name = "gone" }]\n[package.optional')
    assert text != UV
    found = packages("uv.lock", text)
    assert found[("web", "2.0")] == "runtime" and found[("checker", "1.0")] == "unknown"


def test_pipfile_lock_pdm_lock_and_pylock():
    assert packages("Pipfile.lock", json.dumps({
        "_meta": {}, "default": {"Django": {"version": "==3.2"},
                                 "own": {"git": "https://example.com/own.git", "ref": "a"}},
        "develop": {"pytest": {"version": "==7.0"}, "django": {"version": "==3.2"}, "both": {"version": "==1.0"}},
        "server": {"both": {"version": "==1.0"}}})) == {
            ("django", "3.2"): "runtime", ("pytest", "7.0"): "dev", ("both", "1.0"): "unknown"}
    assert packages("pdm.lock", """
[[package]]
name = "a"
version = "1.0"
groups = ["default", "dev"]
[[package]]
name = "b"
version = "1.0"
groups = ["dev"]
[[package]]
name = "c"
version = "1.0"
groups = ["postgres"]
[[package]]
name = "d"
version = "1.0"
git = "https://example.com/d.git"
""") == {("a", "1.0"): "runtime", ("b", "1.0"): "dev", ("c", "1.0"): "unknown"}
    assert packages("pylock.toml", """
lock-version = "1.0"
[[packages]]
name = "attrs"
version = "25.1.0"
wheels = [{name = "attrs-25.1.0-py3-none-any.whl", url = "https://example.com/a.whl"}]
[[packages]]
name = "own"
version = "1.0"
directory = {path = "."}
[[packages]]
name = "forked"
vcs = {type = "git", url = "https://example.com/f.git", commit-id = "a"}
""") == {("attrs", "25.1.0"): "unknown"}


@pytest.mark.parametrize("name", ["uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock"])
def test_a_lock_that_cannot_be_read_says_so(name):
    assert "cannot be read" in pypi.parse(name, b"[[package]\nname = ").problem
    assert pypi.parse(name, b"").packages == []


def test_without_a_toml_reader_the_lock_is_named_as_not_read(monkeypatch):
    monkeypatch.setitem(sys.modules, "tomllib", None)
    monkeypatch.setitem(sys.modules, "tomli", None)
    found = pypi.parse("uv.lock", UV.encode())
    assert found.packages == [] and "Python 3.11" in found.problem


# ---- installed packages ----

METADATA = "Metadata-Version: 2.1\nName: {}\nVersion: {}\n{}\nThe text: Name: other\n"


def test_an_installed_package_states_its_name_version_and_license():
    def read(extra):
        package, = pypi.parse("METADATA", METADATA.format("Flask_Cors", "4.0.0", extra + "\n").encode()).packages
        return package
    assert (read("").name, read("").version, read("").scope, read("").license) == ("flask-cors", "4.0.0", None, None)
    assert read("License-Expression: MIT\nLicense: other").license == {
        "expressions": ["MIT"], "source": "package METADATA"}
    assert read("License: BSD\nClassifier: License :: OSI Approved :: MIT License").license == {
        "names": ["MIT"], "source": "package METADATA"}
    assert read("License: BSD 3-Clause").license == {"names": ["BSD-3-Clause"], "source": "package METADATA"}
    # As the other ecosystems' declarations are named; one the tool has no name for stays as stated.
    assert read("Classifier: License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)\n"
                "Classifier: License :: OSI Approved :: Zope Public License").license["names"] == [
                    "GPL-3.0", "Zope Public License"]
    # A line of blanks belongs to the text it is in (jupyter-server); the header ends at an empty one.
    whole = read("License: BSD 3-Clause License\n        \n        \x0c\n        All rights reserved.\n"
                 "Classifier: License :: OSI Approved :: MIT License\nRequires-Dist: anyio>=3.1.0\n\nRequires-Dist: text")
    assert whole.license["names"] == ["MIT"] and whole.requires == ["anyio>=3.1.0"]
    # A license's whole text is no name.
    assert read("License: Copyright (c) 2020 Example\n        Permission is hereby granted").license is None


def walked(path, label="d", **options):
    walker = Walker(**options)
    return {(i.kind, i.location) for i in walker.walk(path, label)}


@pytest.mark.parametrize("version", ["${IDNA_VERSION}", "$IDNA_VERSION", "{{ idna_version }}", "{{idna}}", "%(idna)s", "%IDNA%", "<version>", "@IDNA@"])
def test_a_version_that_is_yet_to_be_filled_in_is_none(version):
    found = pypi.parse("requirements.txt", f"idna=={version}\nflask==2.0.0.post1+local\nweb === 1.0-Beta_2\n".encode())
    assert [(package.name, package.version) for package in found.packages] == [("flask", "2.0.0.post1+local"), ("web", "1.0-Beta_2")]
    assert [pypi.requirement_name(text) for text in found.unpinned] == ["idna"]


def test_a_comment_does_not_go_on_in_the_next_line():
    found = pypi.parse("requirements.txt", b"# one of C:\\wheels\\\nidna==2.10\nflask \\\n  # the last\nweb \\\n  ==1.0 \\\n  --hash=sha256:aa\n")
    assert [(package.name, package.version) for package in found.packages] == [("idna", "2.10"), ("web", "1.0")]
    assert found.unpinned == ["flask"]


def test_the_walk_yields_python_files_and_opens_wheels(tmp_path):
    root = tmp_path / "d"
    site = root / "venv" / "site-packages"
    for name in ("demo-1.0.dist-info/METADATA", "demo-1.0.dist-info/INSTALLER", "demo-1.0.dist-info/RECORD",
                 "old-1.0-py3.9.egg-info/PKG-INFO", "demo/requirements.txt", "flat-1.0.egg-info"):
        (site / name).parent.mkdir(parents=True, exist_ok=True)
        (site / name).write_text("x")
    for name in ("requirements.txt", "requirements-dev.txt", "dev_requirements.txt", "Requirements/prod.txt", "uv.lock",
                 "pylock.web.toml", "notes.txt", "own.egg-info/PKG-INFO"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("x")
    (root / "demo-2.0-py3-none-any.whl").write_bytes(make_zip({"demo-2.0.dist-info/METADATA": "x",
                                                               "demo/lib/inner.jar": make_zip({}),
                                                               # The author's own, as in site-packages: not installed.
                                                               "demo/docs/requirements.txt": "x",
                                                               "demo/template/poetry.lock": "x",
                                                               "demo/template/go.mod": "x"}))
    assert walked(root) == {
        ("python-package", "d/venv/site-packages/demo-1.0.dist-info/METADATA"),
        ("python-note", "d/venv/site-packages/demo-1.0.dist-info/INSTALLER"),
        ("python-note", "d/venv/site-packages/demo-1.0.dist-info/RECORD"),
        ("python-package", "d/venv/site-packages/old-1.0-py3.9.egg-info/PKG-INFO"),
        ("python-package", "d/venv/site-packages/flat-1.0.egg-info"),
        ("python-lock", "d/requirements.txt"), ("python-lock", "d/requirements-dev.txt"),
        ("python-lock", "d/dev_requirements.txt"), ("python-lock", "d/Requirements/prod.txt"),
        ("python-lock", "d/uv.lock"), ("python-lock", "d/pylock.web.toml"),
        ("python-package", "d/demo-2.0-py3-none-any.whl!/demo-2.0.dist-info/METADATA"),
        ("jar", "d/demo-2.0-py3-none-any.whl!/demo/lib/inner.jar")}


def test_the_walk_reads_eggs_unpacked_and_not(tmp_path):
    """What setup.py install, easy_install and buildout leave: a package and its metadata in one directory or zip."""
    root = tmp_path / "d"
    site = root / "lib" / "python3.8" / "site-packages"
    egg = {"EGG-INFO/PKG-INFO": "x", "EGG-INFO/requires.txt": "x", "demo/requirements.txt": "x", "demo/setup.py": "x"}
    for name, text in egg.items():
        for folder in (site / "Unpacked-1.0-py3.8.egg", root / "eggs" / "Built-1.0-py2.7.egg"):
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text)
    (site / "Zipped-1.0-py3.8.egg").write_bytes(make_zip(egg))
    # A develop install's link and a source tree's own metadata name no installed package.
    (site / "own.egg-link").write_text("/src/own")
    (root / "own.egg-info").mkdir()
    (root / "own.egg-info" / "PKG-INFO").write_text("x")
    assert walked(root) == {
        ("python-package", "d/lib/python3.8/site-packages/Unpacked-1.0-py3.8.egg/EGG-INFO/PKG-INFO"),
        ("python-package", "d/lib/python3.8/site-packages/Zipped-1.0-py3.8.egg!/EGG-INFO/PKG-INFO"),
        ("python-package", "d/eggs/Built-1.0-py2.7.egg/EGG-INFO/PKG-INFO")}


# ---- a scan ----

def advisory(id_, name, versions=(), **more):
    return {"id": id_, "modified": "2026-01-01T00:00:00Z", "aliases": [], "summary": f"flaw in {name}",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": name}, "versions": list(versions), **more}]}


def scanned(tmp_path, files, *advisories, args=()):
    if advisories:
        LocalDb(tmp_path / "db").sync(
            ["osv-pypi"], fetcher=fetcher(ScriptedTransport({"/PyPI/all.zip": osv_zip(*advisories)})), log=lambda m: None)
    app = tmp_path / "app"
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    assert cli.main(offline(tmp_path, app, "-o", str(tmp_path / "out"), *args)) == 0
    return json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))


def test_a_scan_finds_the_vulnerabilities_of_python_packages(tmp_path):
    fixed = [{"type": "ECOSYSTEM", "events": [{"introduced": "3.2a1"}, {"fixed": "3.2.2"}]}]
    result = scanned(tmp_path, {"requirements.txt": "Django==3.2.1\nrequests>=2\n"},
                     advisory("PYSEC-1", "django", ranges=fixed), advisory("GHSA-other", "requests", ["2.0"]))
    component, = result["components"]
    assert (component["purl"], component["ecosystem"], component["scope"]) == (
        "pkg:pypi/django@3.2.1", "pypi", "unknown")
    assert component["evidence"] == [{"method": "pinned in requirements.txt", "confidence": "declared",
                                      "method_coded": {"code": "pinned-in", "values": {"file": "requirements.txt"}}}]
    assert component["vulnerabilities"] == ["PYSEC-1"] and component["vulnerabilities_checked"]
    assert result["vulnerabilities"]["PYSEC-1"]["affects"]["pkg:pypi/django@3.2.1"]["fixed"] == ["3.2.2"]
    assert result["unpinned_requirements"] == [{"file": "app/requirements.txt", "requirements": ["requests>=2"]}]
    assert ("1 requirement states no exact version (app/requirements.txt): which one is installed is not known from it, so "
            "it is looked up only if another file of the project states the version") in result["warnings"]
    assert "nothing to identify" not in " ".join(result["warnings"])
    assert "Python" not in result["not_covered"]
    assert cyclonedx(result)["components"][0]["purl"] == "pkg:pypi/django@3.2.1"


def test_a_project_file_without_versions_is_named_unless_what_locks_it_was_read(tmp_path):
    result = scanned(tmp_path, {"one/pyproject.toml": "[project]", "one/uv.lock": UV, "two/setup.py": "setup(install_requires=['a'])",
                                "three/pyproject.toml": "[project]\ndependencies = ['a']"})
    assert result["not_covered"] == {"Python": ["app/three/pyproject.toml", "app/two/setup.py"]}
    assert any("app/three/pyproject.toml" in w and "no installed versions" in w for w in result["warnings"])


def test_an_included_file_that_was_not_read_is_named(tmp_path):
    result = scanned(tmp_path, {"requirements.txt": "-r base.txt\n-r requirements-more.txt\na==1.0\n",
                                "requirements-more.txt": "b==1.0\n", "docs/base.txt": "c==1.0\n"})
    warned = [w for w in result["warnings"] if "base.txt" in w]
    assert len(warned) == 1 and "requirements-more.txt" not in warned[0]
    assert result["summary"]["incomplete"]["lockfiles_not_read"] == 1 and {item["name"] for item in result["components"]} == {"a", "b"}


def test_the_packages_of_an_image_and_not_those_of_its_distribution(tmp_path):
    def installed(folder, name, version, installer=None, **notes):
        base = f"{folder}/{name}-{version}.dist-info"
        return {f"{base}/METADATA": METADATA.format(name, version, "\n"),
                **({f"{base}/INSTALLER": installer + "\n"} if installer else {}),
                **{f"{base}/{k}.json": json.dumps(v) for k, v in notes.items()}}
    local = "usr/local/lib/python3.12/site-packages"
    image = make_image([{
        **installed(local, "requests", "2.31.0", "pip"),
        **installed("usr/lib/python3/dist-packages", "cryptography", "41.0.7"),
        **installed("usr/lib64/python3.9/site-packages", "rpm-owned", "1.0", "rpm"),
        **installed("usr/lib/python3.12/site-packages", "alpine-pip", "1.0", "pip"),
        # pip's older way with a source package leaves a list of its files and no INSTALLER.
        "usr/lib/python3.12/site-packages/from_sdist-1.0-py3.12.egg-info/PKG-INFO": METADATA.format("from-sdist", "1.0", "\n"),
        "usr/lib/python3.12/site-packages/from_sdist-1.0-py3.12.egg-info/installed-files.txt": "../from_sdist.py\n",
        "usr/lib/python3.12/site-packages/apk_owned-1.0-py3.12.egg-info/PKG-INFO": METADATA.format("apk-owned", "1.0", "\n"),
        **installed("opt/conda/lib/python3.12/site-packages", "numpy", "1.26.0", "conda"),
        **installed(local, "own-code", "1.0", "pip", direct_url={"url": "file:///src", "dir_info": {}}),
        **installed(local, "from-wheel", "1.0", "pip", direct_url={"url": "file:///wheels/x.whl", "archive_info": {}}),
    }])
    result = scanned(tmp_path, {"image.tar": image})
    assert {c["name"] for c in result["components"]} == {"requests", "alpine-pip", "numpy", "from-wheel", "from-sdist"}
    requests, = [c for c in result["components"] if c["name"] == "requests"]
    assert requests["evidence"][0]["method"] == "installed package (dist-info METADATA)"
    assert any("3 Python packages" in w and "distribution" in w for w in result["warnings"])
    assert [(p["package"], p["version"]) for p in result["distribution_packages"]] == [
        ("apk-owned", "1.0"), ("cryptography", "41.0.7"), ("rpm-owned", "1.0")]
    assert result["distribution_packages"][1]["location"].endswith("usr/lib/python3/dist-packages/cryptography-41.0.7.dist-info/METADATA")


BUILT_BY_CONDA = [
    "file:///croot/idna_1714398848350/work", "file:///croot/certifi_1720453481653/work/certifi",
    "file:///home/conda/feedstock_root/build_artifacts/idna_1701026962277/work", "file:///C:/ci/cffi_1625831749306/work",
    "file:///opt/concourse/worker/volumes/live/2fee50cb/volume/cffi_1613246945912/work"]


@pytest.mark.parametrize("address", BUILT_BY_CONDA)
def test_a_package_that_conda_built_is_not_taken_for_a_folder_of_the_project(tmp_path, address):
    """pip notes the folder that conda builds a package in as the one it is from, and conda delivers the note."""
    def installed(name, version, installer, url):
        base = f"env/lib/python3.12/site-packages/{name}-{version}.dist-info"
        return {f"{base}/METADATA": METADATA.format(name, version, "\n"), f"{base}/INSTALLER": installer, f"{base}/REQUESTED": "",
                f"{base}/direct_url.json": json.dumps({"dir_info": {}, "url": url})}
    result = scanned(tmp_path, {**installed("idna", "3.6", "conda", address), **installed("own-code", "1.0", "pip\n", "file:///src/work")},
                     advisory("PYSEC-1", "idna", ["3.6"]))
    component, = result["components"]
    assert (component["name"], component["vulnerabilities"]) == ("idna", ["PYSEC-1"])
    # Whoever copies the files of an environment into one that pip made.
    result = scanned(tmp_path / "pip", installed("idna", "3.6", "pip\n", address))
    assert [c["name"] for c in result["components"]] == ["idna"]


@pytest.mark.parametrize("address", BUILT_BY_CONDA)
def test_what_pip_freeze_says_of_a_package_that_conda_built_is_a_requirement_without_a_version(tmp_path, address):
    result = scanned(tmp_path, {"requirements.txt": f"idna @ {address}\nown-code @ file:///src/own/work\nsix==1.16.0\n"})
    assert [c["name"] for c in result["components"]] == ["six"]
    assert result["unpinned_requirements"] == [{"file": "app/requirements.txt", "requirements": [f"idna @ {address}"]}]
    assert any(w.startswith("1 requirement states no exact version") for w in result["warnings"])


def test_eggs_are_packages_of_the_environment_they_are_in(tmp_path):
    """No distribution packs its own as eggs: one under /usr/lib is there by setup.py install."""
    site = "usr/lib/python3.8/site-packages"
    result = scanned(tmp_path, {
        f"{site}/Demo_App-1.0-py3.8.egg/EGG-INFO/PKG-INFO": METADATA.format("Demo-App", "1.0", "\n"),
        f"{site}/Demo_Lib-2.0-py3.8.egg": make_zip({"EGG-INFO/PKG-INFO": METADATA.format("Demo-Lib", "2.0", "\n")}),
        f"{site}/requests-2.31.0.dist-info/METADATA": METADATA.format("requests", "2.31.0", "Requires-Dist: demo-lib\n"),
        f"{site}/requests-2.31.0.dist-info/INSTALLER": "pip\n"}, advisory("PYSEC-1", "demo-lib", ["2.0"]))
    assert {(c["name"], c["version"]) for c in result["components"]} == {
        ("demo-app", "1.0"), ("demo-lib", "2.0"), ("requests", "2.31.0")}
    lib, = [c for c in result["components"] if c["name"] == "demo-lib"]
    assert lib["evidence"][0]["method"] == "installed package (egg-info)"
    brought, = lib["introduced_by"]
    assert brought["environment"] == f"app/{site}"
    assert [way["path"] for way in brought["paths"]] == [["requests@2.31.0", "demo-lib@2.0"]]


def test_versions_on_the_registry_leave_out_what_was_withdrawn(tmp_path):
    def file(name, yanked=False):
        return {"filename": name, "yanked": yanked}
    document = {"versions": ["1.0", "1.1", "2.0", "3.0"],
                "files": [file("demo_lib-1.0.tar.gz"), file("demo_lib-1.1-py3-none-any.whl", "broken"),
                          file("demo_lib-1.1.tar.gz"), file("demo_lib-2.0-py3-none-any.whl", True)]}
    net = Net(tmp_path / "cache", transport=ScriptedTransport({"/simple/demo-lib/": json.dumps(document).encode()}))
    listing = upgrades.published_versions(net, None, "pypi", "demo-lib")
    # 1.1 still has a file to install; 2.0 has only a yanked one; 3.0 has none.
    assert (sorted(listing.versions), listing.deprecated) == (["1.0", "1.1", "2.0"], frozenset({"2.0"}))


def test_licenses_come_from_the_installed_copy_then_from_the_registry_by_the_public_version(tmp_path):
    transport = ScriptedTransport({"/systems/pypi/packages/torch/versions/2.0.1": {"licenses": ["BSD-3-Clause"]},
                                   "querybatch": lambda m, u, b: {"results": [{} for _ in json.loads(b)["queries"]]},
                                   "/simple/": None})
    app = tmp_path / "app"
    folder = app / "site-packages" / "demo-1.0.dist-info"
    folder.mkdir(parents=True)
    (folder / "METADATA").write_text(METADATA.format("demo", "1.0", "License-Expression: GPL-3.0-only\n"))
    (app / "requirements.txt").write_text("torch==2.0.1+cu118\n")
    result = scan([app], Net(tmp_path / "cache", transport=transport, sleep=lambda s: None), Options())
    licenses = {c["name"]: c["license"] for c in result["components"]}
    assert (licenses["torch"]["expressions"], licenses["torch"]["family"]) == (["BSD-3-Clause"], "permissive")
    assert licenses["demo"]["expressions"] == ["GPL-3.0-only"]
    assert licenses["demo"]["source"] == "package METADATA" and licenses["demo"]["family"] == "strong-copyleft"
    asked, = [json.loads(body)["queries"] for _, url, body in transport.calls if "querybatch" in url]
    assert {(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in asked} == {
        ("PyPI", "torch", "2.0.1"), ("PyPI", "demo", "1.0")}


def test_crosscheck_reads_python_packages_under_any_spelling_and_githubs_pip(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "")
    result = scanned(tmp_path, {"requirements.txt": "Demo_Lib==1.0\n"}, advisory("PYSEC-1", "demo-lib", ["1.0"]))
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\npypi:Demo.Lib,1.0,PYSEC-1\npypi:demo-lib,1.0,CVE-2026-1\n")
    github = {"/advisories?cve_id=CVE-2026-1&type=reviewed": [
        {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "vulnerabilities": [
            {"package": {"ecosystem": "pip", "name": "Demo_Lib"}, "vulnerable_version_range": "< 1.0.post1"}]}]}
    report = crosscheck(result, load_other(str(other)), Net(tmp_path / "cc", transport=ScriptedTransport(github)))
    assert [entry["id"] for entry in report["both"]] == ["PYSEC-1"]
    entry, = report["only_theirs"]
    assert (entry["id"], entry["class"]) == ("CVE-2026-1", "confirmed")


def test_a_gate_does_not_pass_over_a_lock_file_it_could_not_read(tmp_path, capsys):
    app = tmp_path / "app"
    app.mkdir()
    (app / "requirements.txt").write_text("demo==1.0\n")
    LocalDb(tmp_path / "db").sync(["osv-pypi"], fetcher=fetcher(ScriptedTransport({
        "/PyPI/all.zip": osv_zip(advisory("PYSEC-1", "other", ["1.0"]))})), log=lambda m: None)
    gate = offline(tmp_path, app, "-o", str(tmp_path / "out"), "--fail-on", "high", "--no-licenses")
    assert cli.main(gate) == 0
    (app / "poetry.lock").write_text("not [ toml")
    assert cli.main(gate) == 4
    assert "1 lock file(s) not read" in capsys.readouterr().out
    result = json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))
    assert result["summary"]["incomplete"]["lockfiles_not_read"] == 1


def test_an_empty_license_expression_does_not_hide_the_classifier():
    package, = pypi.parse("METADATA", METADATA.format("demo", "1.0", "License-Expression:\nClassifier: License :: OSI Approved :: MIT License\n").encode()).packages
    assert "MIT" in json.dumps(package.license) and "expressions" not in package.license


def test_one_version_in_two_spellings_is_one_component(tmp_path):
    result = scanned(tmp_path, {
        "requirements.txt": "webencodings==0.5\ntorch==2.0.1\nalone==1.0.0\nother==1.0-RC1\n",
        "uv.lock": UV + '[[package]]\nname = "torch"\nversion = "2.0.1+cu118"\nsource = { registry = "https://a.b/c" }\n'
                        '[[package]]\nname = "other"\nversion = "1.0rc1"\nsource = { registry = "https://a.b/c" }\n'
                        '[[package]]\nname = "webencodings"\nversion = "0.5"\nsource = { registry = "https://a.b/c" }\n',
        ".venv/lib/python3.12/site-packages/webencodings-0.5.0.dist-info/METADATA": METADATA.format("webencodings", "0.5.0", "")},
        advisory("PYSEC-1", "webencodings", ["0.5"]))
    listed = {}
    for component in result["components"]:
        listed.setdefault(component["name"], []).append(component["version"])
    # As the installed package writes it, then as a lock file does. A build with a local label is another file.
    assert listed["webencodings"] == ["0.5.0"] and listed["other"] == ["1.0rc1"] and listed["alone"] == ["1.0.0"]
    assert sorted(listed["torch"]) == ["2.0.1", "2.0.1+cu118"]
    component, = [c for c in result["components"] if c["name"] == "webencodings"]
    assert len(component["locations"]) == 3 and component["vulnerabilities"] == ["PYSEC-1"]
    assert result["summary"]["vulnerabilities"]["total"] == 1


UV_PROJECT = '[[package]]\nname = "app"\nversion = "1"\nsource = {editable = "."}\ndependencies = [%s]\n'


@pytest.mark.parametrize("name, text", [
    ("Pipfile.lock", json.dumps({"default": {"broken": {"version": "==1.0", "source": {"type": ["url"]}}}})),
    ("poetry.lock", '[[package]]\nname = "broken"\nversion = "1.0"\n[package.source]\ntype = ["url"]\n'),
    ("poetry.lock", '[[package]]\nname = "broken"\nversion = "1.0"\ncategory = ["main"]\n'),
    ("uv.lock", UV_PROJECT % '{name = ["broken"]}' + '[[package]]\nname = "broken"\nversion = "1.0"\n'),
    ("uv.lock", UV_PROJECT % '{name = "app", extra = [{a = 1}]}' + '[[package]]\nname = "broken"\nversion = "1.0"\n'),
])
def test_a_value_of_the_wrong_kind_does_not_stop_the_scan(name, text):
    package, = pypi.parse(name, text.encode()).packages
    assert (package.name, package.version, package.scope) == (
        "broken", "1.0", "runtime" if name == "Pipfile.lock" else "unknown")
