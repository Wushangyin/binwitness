"""What requires a Python package: the declared ranges and conditions, the relations each lock file or environment
states, and what a scan says."""
import csv
import json
import time

import pytest

from binwitness import pypi, pypitree, uncovered
from binwitness.comparison import compare_results
from binwitness.conditions import Environment, applies, requirement
from binwitness.mcp_server import Config, Service
from binwitness.net import Net
from binwitness.cli import _not_vouched_for
from binwitness.output import gaps, render_summary, write_all
from binwitness.scan import Options, scan
from binwitness.versions import pypi_accepts

from helpers import ScriptedTransport, make_zip


@pytest.mark.parametrize("wanted, inside, outside", [
    ("*", ["1.0", "2!1.0"], []),
    ("", ["1.0"], []),
    (">=1.21.1,<1.27", ["1.21.1", "1.26.18"], ["1.21", "1.27", "2.0"]),
    ("(>=1.21.1, <1.27)", ["1.26"], ["1.27"]),
    (">=1.0 <2.0", ["1.5"], ["2.0"]),
    ("~=1.4.2", ["1.4.2", "1.4.9"], ["1.4.1", "1.5.0"]),
    ("~=1.4", ["1.4", "1.9.9"], ["1.3", "2.0"]),
    ("~=2.0", ["2.0", "2.9"], ["3.0"]),
    ("~=2.2.0", ["2.2.5"], ["2.3.0"]),
    ("==1.2.*", ["1.2", "1.2.9"], ["1.20", "1.3"]),
    ("==1.0.*", ["1.0.3", "1"], ["1.1"]),
    ("!=1.3.*,>=1", ["1.2", "1.4"], ["1.3.1", "0.9"]),
    ("==1.0", ["1.0", "1.0.0", "1.0+cu118"], ["1.0.1"]),
    ("==1.0+cu118", ["1.0+cu118", "1.0.0+CU118"], ["1.0", "1.0+cpu", "1.0.1+cu118"]),
    ("!=1.0+cu118", ["1.0", "1.0+cpu"], ["1.0+cu118"]),
    ("==1.0rc1+cu118", ["1.0rc1+cu118"], ["1.0rc1"]),
    (">=1.0+cu118", ["1.0", "1.1"], ["0.9"]),
    ("===1.0", ["1.0"], ["1.0.0"]),
    ("!=2.2.0,>=1.25.4,<3", ["2.2.1", "2.1"], ["2.2.0", "3.0"]),
    ("<3.1", ["3.0.9"], ["3.1", "3.1rc1", "3.1.dev0"]),
    ("<1.0.post1", ["1.0.dev1"], ["1.0.post1.dev1"]),
    (">1.7", ["1.7.1"], ["1.7", "1.7.post1"]),
    (">1.7.post1", ["1.7.post2"], ["1.7.post1"]),
    (">=1!1.0", ["1!1.0"], ["2.0"]),
    (">=2.0", ["1!1.0"], []),
    (">1.0b2", ["1.0.post1"], ["1.0b2"]),
    # Poetry's own ways of writing it.
    ("^1.2.3", ["1.2.3", "1.9"], ["1.2.2", "2.0"]),
    ("^0.2.3", ["0.2.9"], ["0.3.0"]),
    ("^0.0.3", ["0.0.3"], ["0.0.4"]),
    ("^2", ["2.0.1", "2.9"], ["1.9", "3.0"]),
    ("^0", ["0.9"], ["1.0"]),
    ("~1.2.3", ["1.2.9"], ["1.3.0"]),
    ("~1.2", ["1.2.9"], ["1.3"]),
    ("~1", ["1.9"], ["2.0"]),
    ("9.0.1", ["9.0.1"], ["9.0.2"]),
    ("1.2.*", ["1.2.7"], ["1.3"]),
    (">=2.0.0,<2.0.1 || >2.0.1", ["2.0.0", "2.0.2"], ["2.0.1", "1.0"]),
])
def test_a_python_range_accepts_what_installers_take_for_it(wanted, inside, outside):
    # Of a pre-release a range that names none cannot say that it is taken.
    assert [v for v in inside if pypi_accepts(wanted, v) is not (None if "dev" in v else True)] == []
    assert [v for v in outside if pypi_accepts(wanted, v) is not False] == []


@pytest.mark.parametrize("wanted, version", [
    (None, "1.0"), ("latest", "1.0"), (">=1.0 or so", "1.0"), ("@ https://x/y.whl", "1.0"), (">=", "1.0"),
    ("~=1", "1.0"), (">=1.0", "not-a-version"), (5, "1.0"),
    # Taken only where the installer was told to take pre-releases, which the range does not say.
    (">=1.0", "2.0rc1")])
def test_a_python_range_that_does_not_say_is_not_judged(wanted, version):
    assert pypi_accepts(wanted, version) is None


def test_a_range_that_names_a_pre_release_takes_pre_releases():
    assert pypi_accepts(">=2.0rc1", "2.0rc2") is True and pypi_accepts(">=2.0rc1", "2.0b1") is False


@pytest.mark.parametrize("text, read", [
    ("Werkzeug (>=2.3.3)", ("werkzeug", (), ">=2.3.3", None)),
    ("urllib3[socks,brotli] >= 1.21.1, < 3 ; python_version >= '3.10'",
     ("urllib3", ("socks", "brotli"), ">=1.21.1,<3", "python_version >= '3.10'")),
    ('PySocks!=1.5.7,>=1.5.6; extra == "socks"', ("pysocks", (), "!=1.5.7,>=1.5.6", 'extra == "socks"')),
    ("six", ("six", (), "*", None)),
    ("zope.interface>5", ("zope-interface", (), ">5", None)),
    ("demo @ https://user:secret@example.com/demo-1.0.whl ; python_version > '3'", ("demo", (), None, "python_version > '3'")),
    ("typing-extensions>=4;python_version<'3.11'", ("typing-extensions", (), ">=4", "python_version<'3.11'")),
])
def test_a_requirement_is_read_as_its_name_extras_range_and_condition(text, read):
    assert requirement(text) == read


@pytest.mark.parametrize("text", ["", "-e file:.", ">=1.0", "https://example.com/x.whl", None, 5])
def test_what_names_no_package_is_no_requirement(text):
    assert requirement(text) is None


PY312, FROM_39 = Environment((3, 12), (3, 12)), Environment((3, 9), None)


@pytest.mark.parametrize("condition, environment, holds", [
    ("python_version < '3.10'", PY312, False), ("python_version < '3.10'", FROM_39, None),
    ("python_version < '3.9'", FROM_39, False), ("python_version >= '3.8'", FROM_39, True),
    ("python_version >= '3.10'", PY312, True), ("'3.10' <= python_version", PY312, True),
    ("python_version == '3.12'", PY312, True), ("python_version != '3.12'", PY312, False),
    ("python_version == '3.8'", FROM_39, False), ("python_version == '3.11'", FROM_39, None),
    ("python_version <= '3.12'", PY312, True), ("python_version > '3.12'", PY312, False),
    ("python_full_version < '3.12.4'", PY312, None), ("python_full_version >= '3.12.0'", PY312, True),
    ("python_full_version == '3.12.*'", PY312, True), ("python_full_version < '3.11.4'", PY312, False),
    # 3.12 and 3.12.0 are one version.
    ("python_version >= '3.12.0'", PY312, True), ("python_version < '3.12.0'", PY312, False),
    ("python_version == '3.12.0'", PY312, True), ("python_version != '3.12.0'", PY312, False),
    ("python_version > '3.12.0'", PY312, False), ("python_version <= '3.12.0'", PY312, True),
    ("python_version ~= '3.12.0'", PY312, True), ("python_version >= '3.12.1'", PY312, False),
    ("python_version >= '3.9.0'", FROM_39, True), ("python_version < '3.9.0'", FROM_39, False),
    ("python_version in '3.11 3.12'", PY312, True), ("python_version not in '3.11 3.12'", PY312, False),
    ("python_version in '2.7 3.10'", FROM_39, None),
    ("sys_platform == 'win32'", Environment(windows=True), True),
    ("sys_platform == 'win32'", Environment(windows=False), False),
    ("sys_platform == 'win32'", Environment(), None), ("sys_platform != 'win32'", Environment(windows=False), True),
    ("platform_system == 'Windows'", Environment(windows=False), False), ("os_name == 'nt'", Environment(windows=True), True),
    ("sys_platform == 'darwin'", Environment(windows=True), False),
    ("sys_platform == 'darwin'", Environment(windows=False), None),
    ("platform_python_implementation == 'CPython'", PY312, None),
    ("extra == 'socks'", PY312, False), ("extra == 'socks'", Environment(extras=frozenset({"socks"})), True),
    ("extra == 'Dev_Tools'", Environment(extras=frozenset({"dev-tools"})), True),
    ("python_version < '3.10' and platform_machine == 'arm64'", PY312, False),
    ("python_version >= '3.10' or platform_machine == 'arm64'", PY312, True),
    ("python_version >= '3.10' and platform_machine == 'arm64'", PY312, None),
    ("(python_version < '3' or extra == 'a') and extra == 'b'", Environment((3, 12), (3, 12), extras=frozenset("ab")), True),
    ("python_version < '3' or extra == 'a' and extra == 'b'", Environment((3, 12), (3, 12), extras=frozenset("a")), False),
    (None, PY312, True), ("", PY312, True),
    ("python_version <", PY312, None), ("(extra == 'a'", PY312, None), ("nonsense", PY312, None), ("(" * 5000, PY312, None),
])
def test_a_condition_holds_does_not_or_cannot_be_told(condition, environment, holds):
    assert applies(condition, environment) is holds


def test_a_projects_range_of_python_versions_is_an_environment():
    assert Environment.of_range(">=3.9,<4.0") == Environment((3, 9), None)
    assert Environment.of_range("^3.10") == Environment((3, 10), None)
    assert Environment.of_range(">=3.8") == Environment((3, 8), None)
    assert Environment.of_range(">=3.8,<3.11") == Environment((3, 8), (3, 10))
    assert Environment.of_range("~3.11") == Environment.of_range("==3.11.*") == Environment((3, 11), (3, 11))
    assert Environment.of_range(None) == Environment.of_range("*") == Environment.of_range("odd") == Environment()
    assert Environment.of_range(">=2.7,<3.0 || >=3.6") == Environment((2, 7), None)


# One project in every format: web leads to idna through http-lib, whose socks extra it asks for; tool, which is for
# development, needs http-lib too. What http-lib needs on an older Python is not installed.
POETRY_PROJECT = """
[tool.poetry]
name = "app"
[tool.poetry.dependencies]
python = "^3.9"
Web = "^2.0"
[tool.poetry.group.dev.dependencies]
tool = {version = "~1.0", extras = ["fast"]}
"""
POETRY = """
[[package]]
name = "http-lib"
version = "1.5"
groups = ["main", "dev"]
[package.dependencies]
idna = ">=2,<4"
PySocks = {version = ">=1.5,!=1.5.7", optional = true, markers = "extra == \\"socks\\""}
brotli = {version = "*", optional = true, markers = "extra == \\"brotli\\""}
old-json = {version = ">=1", markers = "python_version < \\"3.8\\""}
[package.extras]
socks = ["PySocks (>=1.5,!=1.5.7)"]

[[package]]
name = "idna"
version = "2.10"

[[package]]
name = "pysocks"
version = "1.7"

[[package]]
name = "old-json"
version = "1.0"

[[package]]
name = "tool"
version = "1.0.4"
[package.dependencies]
http-lib = ">=1.0"

[[package]]
name = "web"
version = "2.1"
[package.dependencies]
Http_Lib = {version = ">=1.0,<2", extras = ["socks"]}

[metadata]
lock-version = "2.1"
python-versions = "^3.9"
"""
UV = """
version = 1
requires-python = ">=3.9"

[[package]]
name = "app"
version = "0.1"
source = { editable = "." }
dependencies = [{ name = "web" }]
[package.dev-dependencies]
dev = [{ name = "tool", extra = ["fast"] }]
[package.metadata]
requires-dist = [{ name = "web", specifier = ">=2.0,<3" }]
[package.metadata.requires-dev]
dev = [{ name = "tool", extras = ["fast"], specifier = "~=1.0.0" }]

[[package]]
name = "http-lib"
version = "1.5"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "idna" }]
[package.optional-dependencies]
socks = [{ name = "pysocks" }]

[[package]]
name = "idna"
version = "2.10"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pysocks"
version = "1.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "tool"
version = "1.0.4"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "http-lib" }]

[[package]]
name = "web"
version = "2.1"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "http-lib", extra = ["socks"] }]
"""
PDM_PROJECT = """
[project]
name = "app"
requires-python = ">=3.9"
dependencies = ["Web>=2.0,<3"]
[dependency-groups]
dev = ["tool[fast]~=1.0.0", {include-group = "other"}]
other = []
"""
PDM = """
[metadata]
groups = ["default", "dev"]
[[metadata.targets]]
requires_python = ">=3.9"

[[package]]
name = "http-lib"
version = "1.5"
groups = ["default", "dev"]
dependencies = ["idna<4,>=2", "old-json>=1; python_version < \\"3.8\\""]

[[package]]
name = "http-lib"
version = "1.5"
extras = ["socks"]
groups = ["default"]
dependencies = ["PySocks!=1.5.7,>=1.5", "http-lib==1.5"]

[[package]]
name = "idna"
version = "2.10"

[[package]]
name = "pysocks"
version = "1.7"

[[package]]
name = "tool"
version = "1.0.4"
dependencies = ["http-lib>=1.0"]

[[package]]
name = "web"
version = "2.1"
dependencies = ["http-lib[socks]<2,>=1.0"]
"""
COMPILED = """#
# This file is autogenerated by pip-compile with Python 3.11
# by the following command:
#
#    pip-compile --extra=dev pyproject.toml
#
http-lib[socks]==1.5 \\
    --hash=sha256:aa \\
    --hash=sha256:bb
    # via
    #   tool
    #   web
idna==2.10
    # via http-lib
PySocks==1.7  # via http-lib
tool==1.0.4
    # via app (pyproject.toml)
web==2.1
    # via
    #   -c limits.txt
    #   -r requirements.in

# The following packages are considered to be unsafe in a requirements file:
# setuptools
"""
PIPFILE = """
[packages]
Web = "<3,>=2.0"
[dev-packages]
tool = {version = "~=1.0.0", extras = ["fast"]}
"""
PIPFILE_LOCK = json.dumps({"_meta": {"requires": {"python_version": "3.11"}}, "default": {
    "http-lib": {"version": "==1.5", "extras": ["socks"]}, "idna": {"version": "==2.10"}, "pysocks": {"version": "==1.7"},
    "web": {"version": "==2.1"}}, "develop": {"tool": {"version": "==1.0.4"}}})
REQUIRES = {
    ("web", "2.1"): ["http-lib[socks]<2,>=1.0"], ("tool", "1.0.4"): ["http-lib>=1.0"], ("idna", "2.10"): [], ("pysocks", "1.7"): [],
    ("http-lib", "1.5"): ["idna<4,>=2", "old-json>=1; python_version < '3.8'", "PySocks!=1.5.7,>=1.5; extra == 'socks'",
                          "brotli; extra == 'brotli'"]}


def relations(filename, text, project=None, requires=None):
    found = pypitree.read(filename, text.encode(), project.encode() if project else None)
    return pypitree.with_requirements(found, lambda name, version: (requires or {}).get((name, version)))


def brought(filename, text, name, version, project=None, requires=None):
    return pypitree.introduced(relations(filename, text, project, requires), name, version)


FORMATS = pytest.mark.parametrize("filename, text, project, requires", [
    ("poetry.lock", POETRY, POETRY_PROJECT, None), ("uv.lock", UV, None, REQUIRES), ("pdm.lock", PDM, PDM_PROJECT, None),
    ("requirements.txt", COMPILED, None, REQUIRES), ("Pipfile.lock", PIPFILE_LOCK, PIPFILE, REQUIRES)],
    ids=["poetry", "uv", "pdm", "pip-compile", "pipenv"])


@FORMATS
def test_every_format_tells_what_leads_to_a_python_package(filename, text, project, requires):
    found = brought(filename, text, "idna", "2.10", project, requires)
    assert found["direct"] is False and [need["package"] for need in found["required_by"]] == ["http-lib@1.5"]
    assert pypi_accepts(found["required_by"][0]["range"], "3.9") and not pypi_accepts(found["required_by"][0]["range"], "4")
    ways = [(way["scope"], way["path"]) for way in found["paths"]]
    scopes = ("unknown", "unknown") if filename == "requirements.txt" else ("runtime", "dev")
    assert sorted(ways, key=lambda way: way[1], reverse=True) == [
        (scopes[0], ["web@2.1", "http-lib@1.5", "idna@2.10"]), (scopes[1], ["tool@1.0.4", "http-lib@1.5", "idna@2.10"])]
    assert found["paths_total"] == 2


@FORMATS
def test_a_dependency_of_an_extra_counts_where_the_extra_is_asked_for(filename, text, project, requires):
    need, = brought(filename, text, "pysocks", "1.7", project, requires)["required_by"]
    assert need["package"] == "http-lib@1.5" and "!=1.5.7" in need["range"] and "when" not in need
    held = relations(filename, text, project, requires)
    assert not any("old-json" in held.labels[key] for key, _, _ in held.needs)


@FORMATS
def test_the_projects_own_requirement_is_told_with_its_range(filename, text, project, requires):
    found = brought(filename, text, "web", "2.1", project, requires)
    need, = found["required_by"]
    assert found["direct"] is True and need["package"] is None
    if filename != "requirements.txt":      # which names the file that asks, not what it asks for
        assert pypi_accepts(need["range"], "2.9") and not pypi_accepts(need["range"], "3.0")
    assert [way["path"] for way in found["paths"]] == [["web@2.1"]]


def entry(name, version, **dependencies):
    needs = "".join(f"{key} = {value}\n" for key, value in dependencies.items())
    return f'[[package]]\nname = "{name}"\nversion = "{version}"\n' + (f"[package.dependencies]\n{needs}\n" if needs else "\n")


SPLIT = '[{version = ">=1.25,<1.27", markers = "python_version < \\"3.10\\""}, ' \
        '{version = ">=1.25,<3", markers = "python_version >= \\"3.10\\""}]'


def test_of_two_versions_each_has_the_ranges_that_take_it_and_the_condition_they_hold_under():
    lock = entry("aws", "1.0", http=SPLIT) + entry("http", "1.26.5") + entry("http", "2.0.7") \
        + '[metadata]\npython-versions = ">=3.8"\n'
    assert brought("poetry.lock", lock, "http", "2.0.7")["required_by"] == [
        {"package": "aws@1.0", "range": ">=1.25,<3", "when": 'python_version >= "3.10"'}]
    # What the lock file keeps for an older Python may be in use on a later one as well.
    assert [need["range"] for need in brought("poetry.lock", lock, "http", "1.26.5")["required_by"]] == [">=1.25,<1.27", ">=1.25,<3"]
    later = lock.replace(">=3.8", ">=3.11")
    assert brought("poetry.lock", later, "http", "2.0.7")["required_by"] == [{"package": "aws@1.0", "range": ">=1.25,<3"}]


def test_a_condition_that_never_holds_or_a_range_that_was_not_taken_is_no_relation():
    lock = entry("aws", "1.0", http='{version = "<2", markers = "python_version < \\"3.8\\""}') + entry("http", "1.26.5") \
        + '[metadata]\npython-versions = ">=3.9"\n'
    assert brought("poetry.lock", lock, "http", "1.26.5")["required_by"] == [{"package": None, "range": None}]
    lock = lock.replace('">=3.9"', '">=3.7"').replace("1.26.5", "2.1")
    assert "aws" not in json.dumps(brought("poetry.lock", lock, "http", "2.1"))


def test_poetry_s_main_group_is_what_ships_and_the_others_are_not():
    project = '[tool.poetry.group.main.dependencies]\nweb = "*"\n[tool.poetry.group.dev.dependencies]\ntool = "*"\n'
    found = brought("poetry.lock", POETRY, "idna", "2.10", project)
    assert {way["path"][0]: way["scope"] for way in found["paths"]} == {"web@2.1": "runtime", "tool@1.0.4": "dev"}


def test_a_version_forced_past_a_range_keeps_the_relation():
    lock = entry("aws", "1.0", http='"<2"') + entry("http", "2.1")
    project = '[project]\ndependencies = ["aws"]\n[tool.pdm.resolution.overrides]\nHTTP = ">=2.1"\n'
    found = brought("poetry.lock", lock, "http", "2.1", project)
    assert found["required_by"] == [{"package": "aws@1.0", "range": "<2"}] and found["overrides"] == [">=2.1"]


def test_without_the_projects_file_the_ways_begin_at_what_nothing_requires():
    found = brought("poetry.lock", POETRY, "idna", "2.10")
    assert found["direct"] is None
    assert [way["path"][0] for way in found["paths"]] == ["web@2.1", "tool@1.0.4"] or \
        [way["path"][0] for way in found["paths"]] == ["tool@1.0.4", "web@2.1"]
    assert brought("poetry.lock", POETRY, "web", "2.1")["direct"] is True


@pytest.mark.parametrize("filename, text", [
    ("requirements.txt", "http-lib==1.5\nidna==2.10\npysocks==1.7\ntool==1.0.4\nweb==2.1\n"), ("Pipfile.lock", PIPFILE_LOCK)])
def test_a_plain_list_of_versions_is_put_in_relation_by_what_the_packages_require(filename, text):
    found = brought(filename, text, "idna", "2.10", requires=REQUIRES)
    # The project may well require it itself: the list does not say.
    assert found["direct"] is None and found["required_by"] == [{"package": "http-lib@1.5", "range": "<4,>=2"}]
    assert sorted(way["path"][0] for way in found["paths"]) == ["tool@1.0.4", "web@2.1"]
    assert "requirements_unknown" not in found
    assert brought(filename, text, "web", "2.1", requires=REQUIRES)["direct"] is True


@pytest.mark.parametrize("more", ["other==3.0\n", "other\n", "-r base.txt\n", "other @ https://example.com/a/b.zip\n"])
def test_with_a_package_of_which_nothing_is_known_none_is_called_the_projects_own(more):
    text = "http-lib==1.5\nidna==2.10\ntool==1.0.4\nweb==2.1\n" + more
    found = brought("requirements.txt", text, "web", "2.1", requires=REQUIRES)
    assert (found["direct"], found["required_by"], found["paths"], found["requirements_unknown"]) == (None, [], [], 1)
    # What is known holds all the same.
    found = brought("requirements.txt", text, "idna", "2.10", requires=REQUIRES)
    assert found["required_by"] == [{"package": "http-lib@1.5", "range": "<4,>=2"}] and found["paths_total"] == 2


def test_uv_and_pip_compile_ask_only_the_packages_that_lead_to_what_was_found():
    assert pypitree.read("uv.lock", UV.encode()).questions({"idna"}) == {("http-lib", "1.5")}
    assert pypitree.read("requirements.txt", COMPILED.encode()).questions({"http-lib"}) == {("tool", "1.0.4"), ("web", "2.1")}
    assert pypitree.read("poetry.lock", POETRY.encode()).questions({"idna"}) == set()
    assert len(pypitree.read("Pipfile.lock", PIPFILE_LOCK.encode()).questions({"idna"})) == 5
    # Without an answer the relation stands, and its range is not known.
    assert brought("uv.lock", UV, "idna", "2.10")["required_by"] == [{"package": "http-lib@1.5", "range": None}]


def test_a_range_is_declared_by_the_package_itself_before_one_of_its_extras():
    requires = {("http-lib", "1.5"): ["idna<4", "idna<3; extra == 'old'", "idna>=9; python_version < '3.5'"]}
    assert brought("uv.lock", UV, "idna", "2.10", requires=requires)["required_by"] == [{"package": "http-lib@1.5", "range": "<4"}]


def test_uvs_overrides_and_its_conditions_are_read():
    lock = UV.replace('dependencies = [{ name = "idna" }]', 'dependencies = [{ name = "idna", marker = "sys_platform == \'win32\'" }]') \
        + '\n[manifest]\noverrides = [{ name = "idna", specifier = "<3" }]\n'
    found = brought("uv.lock", lock, "idna", "2.10")
    assert found["overrides"] == ["<3"] and found["required_by"][0]["when"] == "sys_platform == 'win32'"


def test_the_notes_of_pip_compile_in_one_line_and_for_several_versions():
    text = "# uv pip compile --universal --python-version 3.9 in\n" \
           "http==1.26.5 ; python_version < '3.10'  # via aws, -r in.txt\n" \
           "http==2.0.7 ; python_version >= '3.10'  # via aws\naws==1.0  # via -r in.txt\n"
    assert brought("requirements.txt", text, "http", "2.0.7")["required_by"] == [{"package": "aws@1.0", "range": None}]
    assert brought("requirements.txt", text, "http", "2.0.7")["direct"] is False
    assert brought("requirements.txt", text, "http", "1.26.5")["direct"] is True


def installed(*packages, folder="venv/lib/python3.12/site-packages"):
    """(name, version, what it requires, whether it was asked for, whether it is the project itself)"""
    return pypitree.with_requirements(pypitree.installed(
        [(pypi.PythonPackage(name, version, None, "", requires=requires), asked, own)
         for name, version, requires, asked, own in packages], folder), lambda name, version: None)


HTTP = ("http-lib", "1.5", REQUIRES["http-lib", "1.5"], False, False)


def test_an_environment_tells_by_what_pip_was_asked_for():
    tree = installed(("web", "2.1", REQUIRES["web", "2.1"], True, False), HTTP, ("idna", "2.10", [], False, False),
                     ("pysocks", "1.7", [], False, False), ("brotli", "1.0", [], False, False))
    found = pypitree.introduced(tree, "idna", "2.10")
    assert found["direct"] is False and found["required_by"] == [{"package": "http-lib@1.5", "range": "<4,>=2"}]
    assert [way["path"] for way in found["paths"]] == [["web@2.1", "http-lib@1.5", "idna@2.10"]]
    assert pypitree.introduced(tree, "web", "2.1")["direct"] is True
    assert pypitree.introduced(tree, "pysocks", "1.7")["required_by"] == [{"package": "http-lib@1.5", "range": "!=1.5.7,>=1.5"}]
    # Nobody asked for it, and only an extra names it.
    assert pypitree.introduced(tree, "brotli", "1.0")["required_by"] == [
        {"package": "http-lib@1.5", "range": "*", "when": "extra == 'brotli'"}]


def test_what_an_extra_may_have_brought_in_is_not_called_the_projects_own():
    # Neither an environment nor a list of versions keeps which extras were asked for.
    tree = installed(("http-lib", "1.5", REQUIRES["http-lib", "1.5"], None, False), ("brotli", "1.0", [], None, False))
    found = pypitree.introduced(tree, "brotli", "1.0")
    assert (found["direct"], found["required_by"], found["paths"]) == (None, [], [])
    assert pypitree.introduced(tree, "http-lib", "1.5")["direct"] is True
    # Yet a way from it to another package begins there.
    tree = installed(("http-lib", "1.5", REQUIRES["http-lib", "1.5"], None, False), ("brotli", "1.0", ["idna"], None, False),
                     ("idna", "2.10", [], None, False))
    assert ["brotli@1.0", "idna@2.10"] in [way["path"] for way in pypitree.introduced(tree, "idna", "2.10")["paths"]]


@pytest.mark.parametrize("stated, told", [
    ("brotli<2; extra == 'fast'", True), ("brotli; extra == 'all' and python_version >= '3.8'", True), ("brotli>1; extra == 'fast'", False),
    ("brotli; extra == 'fast' and python_version < '3.8'", False),
    # What a package is developed with is not what somebody uses it with.
    *((f"brotli; extra == '{extra}'", False) for extra in ("test", "tests", "dev", "docs", "lint"))])
def test_what_may_have_brought_a_package_with_an_extra_is_told_apart(stated, told):
    web, brotli, idna = ("web", "2.1", ["http-lib"], None, False), ("brotli", "1.0", ["idna"], None, False), ("idna", "2.10", [], None, False)
    tree = installed(web, ("http-lib", "1.5", [stated], None, False), brotli, idna)
    found = pypitree.introduced(tree, "brotli", "1.0")
    assert (found["required_by"], found["paths"], found["paths_total"]) == ([], [], 0)
    assert found.get("through") == (["http-lib@1.5", "web@2.1"] if told else None)
    found = pypitree.introduced(tree, "idna", "2.10")
    assert ([need["package"] for need in found["required_by"]], [way["path"] for way in found["paths"]]) == (["brotli@1.0"], [["brotli@1.0", "idna@2.10"]])
    assert found.get("through") == (["http-lib@1.5", "web@2.1"] if told else None)
    # Another one requires it in any case.
    tree = installed(web, ("http-lib", "1.5", [stated], None, False), brotli, idna, ("tool", "1.0", ["brotli"], None, False))
    assert "through" not in pypitree.introduced(tree, "brotli", "1.0")


def test_the_project_installed_from_its_folder_states_what_it_requires():
    tree = installed(("app", "0.1", ["http-lib>=1", "brotli>1; extra == 'fast'", "gone; extra == 'x'"], None, True),
                     ("http-lib", "1.5", REQUIRES["http-lib", "1.5"], None, False), ("brotli", "1.1", [], None, False),
                     ("idna", "2.10", [], None, False))
    assert pypitree.introduced(tree, "brotli", "1.1")["required_by"] == [{"package": None, "range": ">1"}]
    found = pypitree.introduced(tree, "idna", "2.10")
    # Its groups for development are not in the metadata: one of them may name it.
    assert found["direct"] is None and [way["path"] for way in found["paths"]] == [["http-lib@1.5", "idna@2.10"]]


def test_a_record_that_says_the_same_of_every_package_says_nothing():
    # pip install -r with a file that pins everything, and a pip from before it kept the record.
    for asked in (True, False):
        tree = installed(("web", "2.1", REQUIRES["web", "2.1"], asked, False), (*HTTP[:3], asked, False),
                         ("idna", "2.10", [], asked, False))
        assert [pypitree.introduced(tree, *package)["direct"] for package in (("web", "2.1"), ("idna", "2.10"))] == [True, None]


@pytest.mark.parametrize("folder, held", [
    ("venv/lib/python3.12/site-packages", False), ("venv/lib/python3.7/site-packages", True), ("venv/Lib/site-packages", None),
    ("python", None)])
def test_the_python_of_an_environment_is_that_of_its_folder(folder, held):
    tree = installed(("aws", "1.0", ["old>=1; python_version < '3.8'"], True, False), ("old", "1.0", [], False, False), folder=folder)
    found = pypitree.introduced(tree, "old", "1.0")["required_by"]
    assert found == ([] if held is False else [{"package": "aws@1.0", "range": ">=1", **({} if held else {"when": "python_version < '3.8'"})}])


def test_a_cycle_of_python_packages_ends():
    lock = entry("a", "1.0", b='"*"') + entry("b", "1.0", a='"*"')
    found = brought("poetry.lock", lock, "a", "1.0")
    assert found["direct"] is None and found["required_by"] == [{"package": "b@1.0", "range": "*"}] and found["paths"] == []


def test_a_version_is_found_in_another_spelling():
    assert brought("poetry.lock", POETRY, "idna", "2.10.0")["paths_total"] == 2


@pytest.mark.parametrize("filename", ["poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements.txt"])
@pytest.mark.parametrize("text", [
    "", "{", "[]", "package = 5", "[[package]]\nname = 5", '[[package]]\nname = "idna"\ndependencies = 5\nmetadata = 3',
    '[[package]]\nname = "idna"\nversion = 2\ndependencies = [5, {name = 3}, {name = "idna", extra = 5}]\n[metadata]\ntargets = 5',
    '[[package]]\nname = "idna"\nversion = "2.10"\n[package.dependencies]\nidna = 5\nx = [5, [5], {version = 5, extras = [5], python = 5}]',
    '[[packages]]\nname = "idna"\ndependencies = "x"', '{"_meta": 5, "default": {"idna": {"version": 5}}, "x": 5}', "# via\n# via x\n  # via y\n--hash=x # via z"])
def test_a_damaged_python_lock_gives_no_relations(filename, text):
    for project in (None, "[", "project = 5\ntool = 5", "[project]\ndependencies = 5\n[tool.poetry]\ngroup = 5\ndependencies = 5",
                    "[tool.poetry.group]\ndev = 5\n[dependency-groups]\na = [5]\nb = 5\n[packages]\nx = 5\n[tool.pdm]\nresolution = 5"):
        found = brought(filename, text, "idna", "2.10", project)
        assert all(need["package"] is None for need in found["required_by"])
        assert all(way["path"] == ["idna@2.10"] for way in found["paths"])


# ---- a scan ----

def advisory(name, bad, fixed):
    return {"id": f"PYSEC-{name}", "modified": "2026-01-01T00:00:00Z", "aliases": [], "summary": f"flaw in {name}",
            "database_specific": {"severity": "HIGH"}, "affected": [{
                "package": {"ecosystem": "PyPI", "name": name}, "versions": [bad],
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


FLAWS = {name: advisory(name, bad, fixed) for name, bad, fixed in (("idna", "2.10", "3.7"), ("web", "2.1", "2.2"))}


FILES = "https://files.pythonhosted.org/packages/ab"


def registry(requires=REQUIRES, more=None):
    """OSV and PyPI, with a finding for idna 2.10 and one for web 2.1."""
    def vulnerable(package, version):
        return package["name"] in FLAWS and version in FLAWS[package["name"]]["affected"][0]["versions"]

    def queried(method, url, body):
        asked = json.loads(body)
        if "queries" not in asked:
            return {"vulns": [FLAWS[asked["package"]["name"]]]}
        return {"results": [{"vulns": [{"id": FLAWS[q["package"]["name"]]["id"], "modified": "2026-01-01T00:00:00Z"}]}
                            if vulnerable(q["package"], q["version"]) else {} for q in asked["queries"]]}

    def versions(name, *numbers):
        return {"name": name, "versions": list(numbers), "files": [
            {"filename": f"{name}-{n}-py3-none-any.whl", "yanked": False} for n in numbers]}
    return ScriptedTransport({
        **(more or {}), "/v1/query": queried, **{f"/v1/vulns/{flaw['id']}": flaw for flaw in FLAWS.values()},
        "pypi.org/simple/idna/": versions("idna", "2.10", "3.7"), "pypi.org/simple/web/": versions("web", "2.1", "2.2"),
        **{f"pypi.org/pypi/{name}/{version}/json": {"info": {"requires_dist": stated or None}, "urls": [
            {"packagetype": "sdist"}, {"packagetype": "bdist_wheel", "url": f"{FILES}/{name}-{version}.whl"}]}
           for (name, version), stated in requires.items()},
        FILES: b"Metadata-Version: 2.1\nName: x\nVersion: 1\n\n"})


def scanned(tmp_path, files, transport=None, offline=False, **options):
    app = tmp_path / "app"
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    net = Net(tmp_path / "cache", transport=transport or registry(), sleep=lambda s: None, offline=offline)
    return scan([app], net, Options(licenses=False, **options))


def component(result, name):
    return next(c for c in result["components"] if c["name"] == name)


def ranges_said(item):
    return {c["code"]: c["text"] for c in item["upgrade"]["caveats"] if c["code"] in ("held-by-range", "within-ranges")}


PLAIN = "http-lib==1.5\nidna==2.10\npysocks==1.7\ntool==1.0.4\nweb==2.1\n"


@pytest.mark.parametrize("files, how", [
    ({"poetry.lock": POETRY, "pyproject.toml": POETRY_PROJECT}, "poetry update idna"),
    ({"uv.lock": UV}, "uv lock --upgrade-package idna"),
    ({"pdm.lock": PDM, "pyproject.toml": PDM_PROJECT}, "pdm update idna"),
    ({"Pipfile.lock": PIPFILE_LOCK, "Pipfile": PIPFILE}, "pipenv update idna"),
    ({"requirements.txt": COMPILED}, "change the version in requirements.txt"),
    ({"requirements.txt": PLAIN}, "change the version in requirements.txt")])
def test_a_scan_names_what_brings_a_vulnerable_python_package_in_and_whether_its_fix_is_in_range(tmp_path, files, how):
    result = scanned(tmp_path, files)
    idna = component(result, "idna")
    entry, = idna["introduced_by"]
    assert entry["lockfile"] == f"app/{list(files)[0]}" and entry["paths_total"] == 2
    assert entry["required_by"] == [{"package": "http-lib@1.5", "range": "<4,>=2"}] or \
        entry["required_by"] == [{"package": "http-lib@1.5", "range": ">=2,<4"}]
    assert how in ranges_said(idna)["within-ranges"]
    line = next(x for x in render_summary(result).splitlines() if "PYSEC-idna" in x)
    assert "brought in by" in line and "and 1 more" in line
    assert "introduced_by" not in component(result, "http-lib")


def test_a_fix_outside_a_range_names_who_holds_it(tmp_path):
    lock = entry("http-lib", "1.5", idna='{version = "<3", markers = "sys_platform == \\"linux\\""}') + entry("idna", "2.10") + "[metadata]\n"
    result = scanned(tmp_path, {"poetry.lock": lock, "pyproject.toml": '[project]\ndependencies = ["http-lib"]'})
    said = ranges_said(component(result, "idna"))
    assert list(said) == ["held-by-range"]
    assert '3.7 is outside the range declared by http-lib@1.5 (<3 when sys_platform == "linux")' in said["held-by-range"]
    assert "npm" not in said["held-by-range"] and "override-dependencies" in said["held-by-range"]


def test_without_the_projects_own_range_a_fix_is_not_called_within_all(tmp_path):
    said = ranges_said(component(scanned(tmp_path, {"poetry.lock": POETRY}), "idna"))
    assert said == {}


def test_only_packages_the_answer_depends_on_are_asked_about(tmp_path):
    transport = registry()
    scanned(tmp_path, {"uv.lock": UV}, transport)
    assert {url for _, url, _ in transport.calls if "/pypi/" in url} == {
        "https://pypi.org/pypi/http-lib/1.5/json"}


@pytest.mark.parametrize("options", [{"offline": True}, {"upgrades": False}])
def test_no_package_is_asked_about_offline_or_without_the_upgrade_advice(tmp_path, options):
    transport = registry()
    # One that has everything: what others leave out is another matter.
    files = {"requirements.txt": PLAIN.replace("\n", " --hash=sha256:aa\n")}
    if "offline" in options:
        scanned(tmp_path, files, transport, upgrades=False)
        transport.calls.clear()
    result = scanned(tmp_path, files, transport, **options)
    assert not [url for _, url, _ in transport.calls if "/pypi/" in url]
    found, = component(result, "idna")["introduced_by"]
    assert (found["direct"], found["required_by"], found["requirements_unknown"]) == (None, [], 5)


def test_a_registry_that_does_not_answer_is_one_warning(tmp_path):
    result = scanned(tmp_path, {"requirements.txt": PLAIN}, registry(more={"/pypi/": (500, b"")}))
    warned = [w for w in result["warnings"] if "require" in w]
    assert len(warned) == 1 and "5 Python packages" in warned[0]
    assert component(result, "idna")["introduced_by"][0]["requirements_unknown"] == 5


def test_a_source_package_whose_requirements_pypi_does_not_state_is_unknown(tmp_path):
    transport = registry(more={"/pypi/tool/": {"info": {"requires_dist": None}, "urls": [{"packagetype": "sdist"}]}})
    found, = component(scanned(tmp_path, {"requirements.txt": PLAIN}, transport), "web")["introduced_by"]
    assert (found["direct"], found["requirements_unknown"]) == (None, 1)


@pytest.mark.parametrize("answer, required_by, unknown", [
    (b"Metadata-Version: 2.1\nName: http-lib\nVersion: 1.5\nRequires-Dist: idna (<4)\n\n",
     [{"package": "http-lib@1.5", "range": "<4"}], None),
    (None, [], 1), (b"no metadata", [], 1)])
def test_what_pypi_did_not_read_from_a_wheel_is_read_from_it(tmp_path, answer, required_by, unknown):
    # bcrypt 3.2.0, cryptography 37.0.1 and others: null, though the wheel states what it requires.
    transport = registry({**REQUIRES, ("http-lib", "1.5"): []}, {f"{FILES}/http-lib-1.5.whl.metadata": answer})
    found, = component(scanned(tmp_path, {"requirements.txt": PLAIN}, transport), "idna")["introduced_by"]
    assert (found["required_by"] if required_by else []) == required_by and found.get("requirements_unknown") == unknown


def test_the_wheel_for_python_2_does_not_tell_what_a_package_requires(tmp_path):
    # azure-storage 0.32.0: null, and the first of its wheels is the one that requires futures.
    wheels = [f"{FILES}/http_lib-1.5-{tag}-none-any.whl" for tag in ("py2", "py3")]
    transport = registry(more={
        "/pypi/http-lib/1.5/json": {"info": {"requires_dist": None}, "urls": [{"packagetype": "bdist_wheel", "url": at} for at in wheels]},
        **{f"{at}.metadata": f"Metadata-Version: 2.0\nName: http-lib\nVersion: 1.5\nRequires-Dist: {name}\n\n".encode()
           for at, name in zip(wheels, ("futures", "idna"))}})
    result = scanned(tmp_path, {"requirements.txt": PLAIN}, transport)
    assert not result["missing_dependencies"]
    assert component(result, "idna")["introduced_by"][0]["required_by"] == [{"package": "http-lib@1.5", "range": "*"}]


def test_a_list_is_for_a_python_that_all_its_packages_run_on(tmp_path):
    transport = registry({("web", "2.1"): [], ("http-lib", "1.5"): ["idna; python_version < '3.8'", "tool; python_version >= '3.9'"],
                          ("idna", "2.10"): [], ("tool", "1.0.4"): ["idna<3; python_version < '3.12'"], ("pysocks", "1.7"): []})
    transport.routes = {"/pypi/web/": {"info": {"requires_dist": [], "requires_python": ">=3.10"}},
                        "/pypi/pysocks/": {"info": {"requires_dist": [], "requires_python": ">=2.7, !=3.0.*"}}, **transport.routes}
    found, = component(scanned(tmp_path, {"requirements.txt": PLAIN}, transport), "idna")["introduced_by"]
    assert found["required_by"] == [{"package": "tool@1.0.4", "range": "<3", "when": "python_version < '3.12'"}]


def test_a_list_for_several_pythons_is_not_for_the_latest_alone(tmp_path):
    transport = registry({("web", "2.1"): [], ("http-lib", "1.5"): ["idna; python_version < '3.8'"], ("idna", "2.10"): []})
    transport.routes = {"/pypi/web/": {"info": {"requires_dist": [], "requires_python": ">=3.10"}}, **transport.routes}
    files = {"requirements.txt": "http-lib==1.5\nidna==2.10\nweb==2.1 ; python_version >= '3.10'\n"}
    found, = component(scanned(tmp_path, files, transport), "idna")["introduced_by"]
    assert found["required_by"] == [{"package": "http-lib@1.5", "range": "*", "when": "python_version < '3.8'"}]


def test_a_file_that_is_taken_in_is_read_with_the_one_that_does(tmp_path):
    result = scanned(tmp_path, {"requirements/base.txt": "web==2.1\nhttp-lib==1.5\n",
                                "requirements/prod.txt": "-r base.txt\n-r prod.txt\nidna==2.10\n",
                                "requirements/dev.txt": "-r gone.txt\nidna==2.10\n"})
    prod, dev = component(result, "idna")["introduced_by"][::-1]
    assert prod["required_by"] == [{"package": "http-lib@1.5", "range": "<4,>=2"}] and "requirements_unknown" not in prod
    assert dev["required_by"] == [] and dev["requirements_unknown"] == 1


def environment(folder, *packages):
    """(name, version, what it requires, further files)"""
    files = {}
    for name, version, requires, notes in packages:
        base = f"{folder}/{name.replace('-', '_')}-{version}.dist-info"
        files[f"{base}/METADATA"] = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n" \
            + "".join(f"Requires-Dist: {stated}\n" for stated in requires) + "\n"
        files |= {f"{base}/{note}": text for note, text in notes.items()}
    return files


@pytest.mark.parametrize("folder, base, production", [
    ("requirements/", "base.txt", "production.txt"), ("", "requirements-common.txt", "requirements.txt")])
def test_files_of_requirements_that_take_in_each_other_are_installed_together(tmp_path, folder, base, production):
    def entries(name, files):
        result = scanned(tmp_path / name, {f"{folder}{at}": text for at, text in files.items()}, registry())
        return [(entry["lockfile"].removeprefix(f"app/{folder}"), [at.removeprefix(f"app/{folder}") for at in entry.get("installed_with", ())],
                 [need["package"] for need in entry["required_by"]], [way["path"][0] for way in entry["paths"]], entry.get("requirements_unknown"))
                for entry in component(result, "idna")["introduced_by"]]
    # What requires it is in the files that take in the one it is in, and not in one beside these.
    assert entries("below", {base: "idna==2.10\n", production: f"-r {base}\nweb==2.1\nhttp-lib==1.5\n", "requirements-dev.txt": f"-r {base}\ntool==1.0.4\n",
                             "requirements-docs.txt": "http-lib==1.5\n"}) == [
        (base, sorted([production, "requirements-dev.txt"]), ["http-lib@1.5"], ["tool@1.0.4", "web@2.1"], None)]
    assert entries("above", {base: "http-lib==1.5\n", production: f"-r {base}\nidna==2.10\n"}) == [
        (production, [base], ["http-lib@1.5"], ["http-lib@1.5"], None)]
    # Not directly, with one of which it is not known what it requires.
    assert entries("unknown", {base: "idna==2.10\n", "requirements-more.txt": f"-r {base}\n", production: "-r requirements-more.txt\nweb==2.1\nmystery==1.0\n"}) == [
        (base, sorted(["requirements-more.txt", production]), [], [], 1)]
    # Each takes in the other one; and none does.
    assert entries("both", {base: f"-r {production}\nidna==2.10\n", production: f"-r {base}\nhttp-lib==1.5\n"}) == [
        (base, [production], ["http-lib@1.5"], ["http-lib@1.5"], None)]
    assert entries("alone", {production: "idna==2.10\n"}) == [(production, [], [None], ["idna@2.10"], None)]


def test_what_pip_compile_tells_of_a_file_stays_with_it_when_another_one_takes_it_in(tmp_path):
    files = {"requirements.txt": COMPILED, "requirements-dev.txt": "-r requirements.txt\nother==1.0\n"}
    more = {"/pypi/other/1.0/json": {"info": {"requires_dist": ["idna"]}}}
    alone, together = ({key: value for key, value in component(scanned(tmp_path / name, each, registry(more=more)), "idna")["introduced_by"][0].items()}
                       for name, each in (("alone", {"requirements.txt": COMPILED}), ("together", files)))
    assert together.pop("installed_with") == ["app/requirements-dev.txt"]
    assert together["required_by"] == [*alone["required_by"], {"package": "other@1.0", "range": "*"}]
    assert together | {"required_by": alone["required_by"]} == alone


NEEDS_HTTP, NEEDS_IDNA, NEEDS_SOCKS = {"http-lib": "<2,>=1.0"}, {"idna": "<4,>=2"}, {"pysocks": "!=1.5.7,>=1.5"}
BY_UV = "# This file was autogenerated by uv via the following command:\n#    uv pip compile requirements.in -o requirements.txt\n"


@pytest.mark.parametrize("files, expected", [
    ({"requirements.txt": "web==2.1\n"}, {"requirements.txt": NEEDS_HTTP}),
    # An extra that another package asks for, one that the list does, and one that nobody does.
    ({"requirements.txt": "web==2.1\nhttp-lib==1.5\n"}, {"requirements.txt": NEEDS_IDNA | NEEDS_SOCKS}),
    ({"requirements.txt": "http-lib[socks]==1.5\nidna==2.10\n"}, {"requirements.txt": NEEDS_SOCKS}),
    ({"requirements.txt": "http-lib==1.5\nidna==2.10\n"}, {}), ({"requirements.txt": PLAIN}, {}),
    # Named without its version, which is told of already; or not for every system.
    ({"requirements.txt": "web==2.1\nhttp-lib>=1\n"}, {}), ({"requirements.txt": "web==2.1; python_version < '3.8'\n"}, {}),
    # An extra that is not asked for on every system.
    ({"requirements.txt": "http-lib==1.5\nhttp-lib[socks]==1.5; sys_platform != 'win32'\nidna==2.10\n"}, {}),
    # Of the files that belong together, in either direction, and of those beside them.
    ({"requirements/base.txt": "http-lib==1.5\n", "requirements/prod.txt": "-r base.txt\nidna==2.10\n"}, {}),
    ({"requirements/base.txt": "http-lib==1.5\n", "requirements/prod.txt": "-r base.txt\ntool==1.0.4\n"},
     {"requirements/base.txt": NEEDS_IDNA}),
    ({"requirements.txt": "http-lib==1.5\n", "requirements-more.txt": "idna==2.10\n"}, {}),
    ({"service/requirements.txt": "http-lib==1.5\n", "requirements.txt": "idna==2.10\n"}, {}),
    ({"service/requirements.txt": "http-lib==1.5\n", "requirements.txt": "idna==4.0\n"}, {"service/requirements.txt": NEEDS_IDNA}),
    ({"service/requirements.txt": "http-lib==1.5\n", "other/requirements.txt": "idna==2.10\n"}, {"service/requirements.txt": NEEDS_IDNA}),
    # A file of constraints installs nothing, and states the versions of what is.
    ({"requirements.txt": "-c requirements-limits.txt\nidna==2.10\n", "requirements-limits.txt": "web==2.1\n"}, {}),
    ({"requirements.txt": "-c requirements-limits.txt\nhttp-lib==1.5\n", "requirements-limits.txt": "idna==2.10\n"}, {}),
    # In the versions that it states of what the others ask for without one.
    ({"requirements.txt": "-c requirements-limits.txt\nweb\n", "requirements-limits.txt": "web==2.1\ntool==1.0.4\n"},
     {"requirements.txt": NEEDS_HTTP}),
    ({"requirements.txt": "-c requirements-limits.txt\nweb>=2\n", "requirements-limits.txt": "web==2.1\nhttp-lib==1.5\n"}, {}),
    ({"requirements/base.txt": "http-lib[socks]\nidna==2.10\n", "requirements/prod.txt": "-r base.txt\n-c limits.txt\n",
      "requirements/limits.txt": "http-lib==1.5\n"}, {"requirements/base.txt": NEEDS_SOCKS}),
    # One of which only the name tells that it is one.
    ({"requirements/constraints.txt": "web==2.1\n"}, {}),
    # A word of whoever wrote the list is no note of pip-compile's, which has one at each package of what is there for it.
    ({"requirements.txt": "web==2.1  # via our own mirror\n"}, {"requirements.txt": NEEDS_HTTP}),
    ({"requirements.txt": "web==2.1\n    # via the proxy\ntool==1.0.4\n"}, {"requirements.txt": {"http-lib": ">=1.0"}}),
    ({"requirements.txt": "web==2.1  # via tool\ntool==1.0.4  # pinned\n"}, {"requirements.txt": {"http-lib": ">=1.0"}}),
    # What was added to a compiled list by hand has none.
    ({"requirements.txt": f"{BY_UV}idna==2.10\n    # via -r requirements.in\nweb==2.1\n"}, {"requirements.txt": NEEDS_HTTP}),
    ({"requirements.txt": BY_UV.replace("pip compile", "export") + "idna==2.10\n    # via app\nweb==2.1\n"}, {"requirements.txt": NEEDS_HTTP}),
    ({"requirements.txt": BY_UV.replace("compile", "compile --no-deps") + "web==2.1\n    # via -r requirements.in\n"}, {"requirements.txt": NEEDS_HTTP}),
    ({"requirements.txt": BY_UV + "web==2.1\n"}, {}),
    # Told to leave some out, with hashes or without; uv pip compile names them at the end, whatever is at the top.
    *(({"requirements.txt": BY_UV.replace("pip compile", f"export {option}") + f"web==2.1{hashes}\n    # via app\n"}, {"requirements.txt": NEEDS_HTTP})
      for option in ("--no-emit-package http-lib", "--no-install-package http-lib", "--prune=http-lib") for hashes in ("", " \\\n    --hash=sha256:aa")),
    ({"requirements.txt": BY_UV.replace("pip compile", "export --no-emit-project") + "web==2.1\n    # via app\n"}, {}),
    ({"requirements.txt": "# make requirements\nweb==2.1\n    # via -r requirements.in\n\n# The following packages were excluded from the output:\n# http-lib\n"},
     {"requirements.txt": NEEDS_HTTP}),
    # A requirement over several lines.
    ({"requirements.txt": "http-lib[socks] \\\n    ==1.5\nidna==2.10\n"}, {"requirements.txt": NEEDS_SOCKS}),
    ({"requirements.txt": "web==2.1 \\\n    ; sys_platform != 'win32'\n"}, {}),
    ({"requirements.txt": "# one of C:\\wheels\\\nweb==2.1\n"}, {"requirements.txt": NEEDS_HTTP}),
    # What is not for those who use the project, and copies of packages.
    *(({at: "web==2.1\n"}, {}) for at in ("requirements-dev.txt", "requirements/test.txt", "docs/requirements.txt", "tests/requirements.txt",
                                          "bower_components/x/requirements.txt")),
    ({"vendor/requirements.txt": "web==2.1\n"}, {"vendor/requirements.txt": NEEDS_HTTP}),
    ({"vendor/x/requirements.txt": "web==2.1\n", "vendor/modules.txt": "# github.com/x v1.0.0\n"}, {})])
def test_what_the_packages_of_a_list_require_and_nothing_states_is_told(tmp_path, files, expected):
    result = scanned(tmp_path, files)
    assert result["missing_dependencies"].get("Python", {}) == {f"app/{at}": asks for at, asks in expected.items()}
    assert [warning for warning in result["warnings"] if "asked for and not found" in warning] == ([] if not expected else [
        uncovered.missing_warning("Python", result["missing_dependencies"]["Python"])])


def test_an_environment_has_what_a_list_leaves_out(tmp_path):
    result = scanned(tmp_path, {"requirements.txt": "web==2.1\n", **environment(SITE, ("http-lib", "1.5", [], {}))})
    assert result["missing_dependencies"] == {}


@pytest.mark.parametrize("listing, wheels, has_it", [
    ("requirements.txt", "wheels", True), ("deploy/requirements.txt", "deploy/offline/wheels", True), ("src/requirements.txt", "packages", True),
    ("requirements/base.txt", "wheels", True), ("api/requirements.txt", "web/wheels", False)])
def test_a_folder_of_wheels_beside_it_has_what_a_list_leaves_out(tmp_path, listing, wheels, has_it):
    result = scanned(tmp_path, {listing: "web==2.1\n", f"{wheels}/http_lib-1.5-py3-none-any.whl": make_zip({
        "http_lib/__init__.py": "", "http_lib-1.5.dist-info/METADATA": "Metadata-Version: 2.1\nName: http-lib\nVersion: 1.5\n"})})
    assert ("http-lib" in str(result["missing_dependencies"])) is not has_it


@pytest.mark.parametrize("text", [
    COMPILED, "web==2.1 --hash=sha256:aa\n", "web==2.1 \\\n    --hash=sha256:aa\n",
    # Without the lines at the top, or without the notes; an older pip-compile has none at what the project itself asks for.
    "web==2.1\n    # via -r requirements.in\ntool==1.0.4\n    # via web\n", "web==2.1  # via app (pyproject.toml)\ntool==1.0.4  # via web, -r more.in\n",
    COMPILED.partition("http-lib")[0] + "web==2.1\ntool==1.0.4  # via web\n",
    # uv export names the project alone, which is not in the list with --no-emit-project.
    BY_UV.replace("pip compile", "export") + "web==2.1\n    # via app\ntool==1.0.4\n    # via web\n"])
def test_a_list_that_has_everything_is_not_asked_about(tmp_path, text):
    """pip installs nothing that is not in a list with hashes, and pip-compile writes all that it found."""
    transport = registry(requires={**REQUIRES, ("web", "2.1"): ["nowhere"], ("tool", "1.0.4"): ["nowhere"]})
    assert scanned(tmp_path, {"requirements.txt": text}, transport)["missing_dependencies"] == {}
    assert not any("/pypi/tool/" in url for _, url, _ in transport.calls)


@pytest.mark.parametrize("comment", ["# pip install --require-hashes, with --hash=sha256:aa of each\nweb==2.1\n", "web==2.1  # no --hash=sha256:aa\n"])
def test_a_list_that_only_speaks_of_hashes_has_none(tmp_path, comment):
    assert scanned(tmp_path, {"requirements.txt": comment})["missing_dependencies"] == {"Python": {"app/requirements.txt": NEEDS_HTTP}}


def test_what_a_list_leaves_out_is_asked_when_its_packages_are_and_whether_or_not_upgrades_are(tmp_path):
    transport = registry()
    result = scanned(tmp_path, {"requirements.txt": "web==2.1\n"}, transport, vulnerabilities=False)
    assert result["missing_dependencies"] == {} and not transport.calls
    result = scanned(tmp_path, {"requirements.txt": "web==2.1\n"}, transport, upgrades=False)
    assert result["missing_dependencies"] == {"Python": {"app/requirements.txt": NEEDS_HTTP}}


@pytest.mark.parametrize("text", ["a" + " " * 30000 + "x", "a" + "\n" * 30000 + "x", "a [" + " " * 30000, "a" + " " * 30000 + "["])
def test_a_requirement_of_much_white_space_is_read_in_time(text):
    started = time.process_time()
    assert requirement(text) is None
    assert time.process_time() - started < 0.5


def test_that_pypi_did_not_tell_what_a_list_leaves_out_is_told(tmp_path):
    broken = registry(more={"/pypi/tool/1.0.4/json": (503, b"")})
    result = scanned(tmp_path, {"requirements.txt": "tool==1.0.4\n"}, broken)
    assert result["missing_dependencies"] == {}
    assert [warning.partition(":")[0] for warning in result["warnings"]] == [
        "what 1 Python package requires could not be read from PyPI, so what brings in the vulnerable ones, and what the requirements files "
        "leave out, may be incomplete"]
    assert result["summary"]["incomplete"] == {"requirements_not_looked_up": 1}


def test_that_it_is_not_known_offline_what_a_list_leaves_out_is_told(tmp_path):
    transport = registry()
    whole = {"requirements.txt": PLAIN.replace("\n", " --hash=sha256:aa\n")}
    assert "requirements_not_looked_up" not in scanned(tmp_path, whole, transport, upgrades=False)["summary"]["incomplete"]
    # The advisories are in the cache now, and what the packages require is not.
    files = {"requirements.txt": "web==2.1\nmystery==1.0\n"}
    result = scanned(tmp_path / "2", files, transport, upgrades=False)
    # PyPI does not have the other one.
    assert result["missing_dependencies"] and "requirements_not_looked_up" not in result["summary"]["incomplete"]
    again = scanned(tmp_path / "2", files, transport, offline=True, upgrades=False)
    assert again["missing_dependencies"] == result["missing_dependencies"]
    assert "requirements_not_looked_up" not in again["summary"]["incomplete"]
    offline = scanned(tmp_path / "3", files, offline=True, upgrades=False)
    assert offline["missing_dependencies"] == {} and offline["summary"]["incomplete"]["requirements_not_looked_up"] == 2
    said = "what 2 package(s) of the requirements files bring in not looked up"
    assert said in render_summary(offline) and said in gaps(offline)
    # The gate passes, as it does with what is known to be left out, and says so too.
    assert "what 2 packages of the requirements files bring in" in _not_vouched_for(offline)
    assert not [text for text in _not_vouched_for(again) if "bring" in text]
    # Another machine's lists are not asked about with --no-vulns.
    assert "requirements_not_looked_up" not in scanned(tmp_path / "4", files, offline=True, vulnerabilities=False)["summary"]["incomplete"]


def test_a_finding_that_a_shorter_list_leaves_out_is_not_said_to_be_fixed(tmp_path):
    before = scanned(tmp_path / "before", {"requirements.txt": PLAIN})
    after = scanned(tmp_path / "after", {"requirements.txt": "web==2.1\ntool==1.0.4\n"})
    told = {entry["package"]: entry["status"] for entry in compare_results(before, after)["findings"]}
    assert told == {"idna": "unconfirmed", "web": "remaining"}


@pytest.mark.parametrize("file, text, idna", [
    ("requirements.txt", "web==2.2\n", "unconfirmed"),
    # Of what has everything that is installed, one that is gone from it is gone.
    ("requirements.txt", "web==2.2 --hash=sha256:aa\n", "fixed"), ("poetry.lock", entry("web", "2.2") + "[metadata]\n", "fixed")])
def test_what_a_shorter_list_brings_in_may_be_what_it_had_where_pypi_did_not_tell(tmp_path, file, text, idna):
    was = {"requirements.txt": PLAIN, "poetry.lock": entry("web", "2.1") + entry("idna", "2.10") + "[metadata]\n"}[file]
    before = scanned(tmp_path / "before", {file: was})
    after = scanned(tmp_path / "after", {file: text}, registry(more={"/pypi/web/2.2/json": (503, b"")}))
    told = {entry["package"]: entry["status"] for entry in compare_results(before, after)["findings"]}
    assert told == {"idna": idna, "web": "fixed"}


PIP, ASKED = {"INSTALLER": "pip\n"}, {"INSTALLER": "pip\n", "REQUESTED": ""}
SITE = "venv/lib/python3.12/site-packages"


def test_an_environment_needs_no_registry(tmp_path):
    transport = registry()
    result = scanned(tmp_path, environment(SITE, ("web", "2.1", REQUIRES["web", "2.1"], ASKED),
                                           ("http-lib", "1.5", REQUIRES["http-lib", "1.5"], PIP), ("idna", "2.10", [], PIP)), transport)
    idna = component(result, "idna")
    assert idna["introduced_by"] == [{
        "environment": f"app/{SITE}", "direct": False, "required_by": [{"package": "http-lib@1.5", "range": "<4,>=2"}],
        "paths": [{"scope": "unknown", "path": ["web@2.1", "http-lib@1.5", "idna@2.10"]}], "paths_total": 1}]
    assert "pip install --upgrade idna" in ranges_said(idna)["within-ranges"]
    assert not [url for _, url, _ in transport.calls if "/pypi/" in url]


def test_an_environment_does_not_repeat_the_lock_file_beside_it(tmp_path):
    files = {"uv.lock": UV, **environment(".venv/lib/python3.12/site-packages", ("idna", "2.10", [], {}), ("web", "2.1", [], {})),
             **environment("tools/other/lib/python3.12/site-packages", ("idna", "2.10", [], {}))}
    assert [e.get("lockfile", e.get("environment")) for e in component(scanned(tmp_path, files), "idna")["introduced_by"]] == [
        "app/uv.lock", "app/tools/other/lib/python3.12/site-packages"]


def test_a_package_another_one_ships_a_copy_of_is_brought_in_by_that_one(tmp_path):
    files = {**environment(SITE, ("setuptools", "70.0", [], ASKED), ("web", "2.1", [], PIP)),
             **environment(f"{SITE}/setuptools/_vendor", ("idna", "2.10", [], {})),
             **environment(f"{SITE}/pkg_resources/_vendor", ("idna", "2.10", [], {}))}
    idna = component(scanned(tmp_path, files), "idna")
    found, = idna["introduced_by"]
    assert found["direct"] is False and found["required_by"] == [
        {"package": "setuptools@70.0", "range": None, "bundled_in": "setuptools@70.0"}]
    assert [way["path"] for way in found["paths"]] == [["setuptools@70.0", "idna@2.10"]]
    assert "embedded-in-host" in [c["code"] for c in idna["upgrade"]["caveats"]] and ranges_said(idna) == {}


def test_a_copy_in_a_folder_that_no_package_is_named_after_has_an_unknown_source(tmp_path):
    files = {**environment(SITE, ("web", "2.1", [], ASKED)), **environment(f"{SITE}/thing/vendor", ("idna", "2.10", [], {}))}
    found, = component(scanned(tmp_path, files), "idna")["introduced_by"]
    assert (found["direct"], found["required_by"], found["paths"]) == (None, [], [])


def test_a_folder_of_wheels_is_one_environment(tmp_path):
    def wheel(*package):
        return make_zip({name.removeprefix("x/"): text for name, text in environment("x", package).items()})
    result = scanned(tmp_path, {"wheels/http_lib-1.5-py3-none-any.whl": wheel("http-lib", "1.5", ["idna<4"], {}),
                                "wheels/idna-2.10-py3-none-any.whl": wheel("idna", "2.10", [], {})})
    found, = component(result, "idna")["introduced_by"]
    assert found["environment"] == "app/wheels" and found["required_by"] == [{"package": "http-lib@1.5", "range": "<4"}]


def test_a_package_from_a_repository_is_named_where_it_brings_another_in(tmp_path):
    address = {"direct_url.json": json.dumps({"url": "https://example.com/own", "vcs_info": {"vcs": "x"}})}
    result = scanned(tmp_path, environment(SITE, ("own", "1.0", ["idna<4"], {**ASKED, **address}), ("idna", "2.10", [], PIP)))
    assert [way["path"] for way in component(result, "idna")["introduced_by"][0]["paths"]] == [["own@1.0", "idna@2.10"]]


def test_the_table_and_the_mcp_answers_name_what_brings_a_python_package_in(tmp_path):
    result = scanned(tmp_path, environment(SITE, ("http-lib", "1.5", ["idna<4"], ASKED), ("idna", "2.10", [], PIP)))
    write_all(result, tmp_path / "results" / "one")
    with open(tmp_path / "results" / "one" / "components.csv", encoding="utf-8-sig", newline="") as file:
        rows = {row["purl"]: row for row in csv.DictReader(file)}
    assert rows["pkg:pypi/idna@2.10"]["brought in by"] == "http-lib@1.5 > idna@2.10"
    served = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(tmp_path / "c", offline=True))
    scan_id = served.open_result(str(tmp_path / "results" / "one"))["scan_id"]
    step = next(s for s in served.upgrade_plan(scan_id)["plan"] if s["component"] == "pkg:pypi/idna@2.10")
    assert step["brought_in_by"] == {"direct": False, "total": 1, "paths": ["http-lib@1.5 > idna@2.10"]}
    # Where the environment is is told when asked for, as for the component itself.
    assert "environment" not in served.get_component(scan_id, "pkg:pypi/idna@2.10")["component"]["introduced_by"][0]
    located = served.get_component(scan_id, "pkg:pypi/idna@2.10", include_locations=True)["component"]
    assert located["introduced_by"][0]["environment"] == f"app/{SITE}"


def test_what_may_bring_a_package_in_is_left_out_where_it_is_not_known(tmp_path):
    result = scanned(tmp_path, {"requirements.txt": "idna==2.10\nmystery==1.0\n"})
    found = component(result, "idna")
    assert [(e["direct"], e["paths"], e["requirements_unknown"]) for e in found["introduced_by"]] == [(None, [], 1)]
    write_all(result, tmp_path / "results" / "one")
    text = render_summary(result)
    assert "PYSEC-idna" in text and "brought in" not in text
    service = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(tmp_path / "c", offline=True))
    scan_id = service.open_result(str(tmp_path / "results" / "one"))["scan_id"]
    entry = next(e for e in service.review_queue(scan_id)["queue"] if "idna" in e["component"])
    assert "brought_in_by" not in entry
