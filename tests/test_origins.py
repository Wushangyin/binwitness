"""Packages that do not come from the registry: which are listed, which are named in a warning, which are the project's."""
import json
import time
from pathlib import Path

import pytest

from binwitness import npm, npmtree, pypi, upgrades, vulns
from binwitness.net import Net
from binwitness.origins import ARCHIVE, FOLDER, REGISTRY, REPOSITORY, Found, host_of, of_address, without_credentials
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, make_image, make_jar
from test_comparison import told as became_of
from test_comparison import with_finding

LOCKS = Path(__file__).parent / "data" / "from-elsewhere"


@pytest.mark.parametrize("address, origin", [
    ("https://registry.npmjs.org/ms/-/ms-2.0.0.tgz", REGISTRY),
    ("https://npm.example.com/repository/all/@scope/lib/-/lib-1.0.0.tgz#5608", REGISTRY),
    ("https://npm.pkg.github.com/download/@owner/lib/1.0.0/abc", REGISTRY),
    ("https://gitlab.com/api/v4/projects/7/packages/npm/@owner/lib/-/@owner/lib-1.0.0.tgz", REGISTRY),
    ("https://gitlab.com/api/v4/groups/7/-/packages/npm/@owner/lib/-/@owner/lib-1.0.0.tgz", REGISTRY),
    ("https://gitlab.com/api/v4/packages/npm/@owner/lib/-/@owner/lib-1.0.0.tgz", REGISTRY),
    ("https://gitlab.com/api/v4/projects/7/repository/archive.tar.gz?sha=abc", REPOSITORY),
    ("https://files.pythonhosted.org/packages/aa/bb/demo-1.0.tar.gz", REGISTRY),
    # Mirrors: where npmmirror's registry sends one on to, and PyPI's own layout on a host of somebody else's.
    ("https://cdn.npmmirror.com/packages/%40scope/lib/1.0.0/lib-1.0.0.tgz", REGISTRY),
    (f"https://mirrors.example.com/pypi/packages/0a/1b/{'2c' * 30}/demo-1.0.tar.gz", REGISTRY),
    ("https://pkgs.dev.azure.com/org/_packaging/feed/npm/registry/lib/-/lib-1.0.0.tgz", REGISTRY),
    ("https://cdn.sheetjs.com/xlsx-0.19.3/xlsx-0.19.3.tgz", ARCHIVE),
    ("https://user:secret@files.example.com/demo-1.0-py3-none-any.whl#sha256=aa", ARCHIVE),
    # A file its author built and put beside a release, not a copy of the repository.
    ("https://github.com/owner/models/releases/download/v3/model-3.7.1-py3-none-any.whl", ARCHIVE),
    ("file:packed-lib-2.4.1.tgz", ARCHIVE),
    ("file:./packed-lib-2.4.1.tgz#./packed-lib-2.4.1.tgz::hash=ddcbf2&locator=probe%40workspace%3A.", ARCHIVE),
    ("wheels/demo-1.0-py3-none-any.whl", ARCHIVE),
    ("git+ssh://git@github.com/owner/lib.git#a80ee0d", REPOSITORY),
    ("git@example.com:owner/lib.git", REPOSITORY),
    ("ssh://git@example.com/owner/lib", REPOSITORY),
    ("hg+https://example.com/lib", REPOSITORY),
    ("github:owner/lib#3.0.1", REPOSITORY),
    ("https://git.example.com/owner/lib.git#commit=a80ee0d", REPOSITORY),
    ("https://codeload.github.com/owner/lib/tar.gz/a80ee0d", REPOSITORY),
    ("https://user:secret@github.com/owner/lib/archive/main.zip", REPOSITORY),
    ("https://gitlab.example.com/owner/lib/-/archive/v1/lib-v1.tar.gz", REPOSITORY),
    ("file:own", FOLDER), ("file:./own#./own::hash=9797c2", FOLDER), ("../sibling", FOLDER), (".", FOLDER),
    ("workspace:packages/a", FOLDER), ("link:../a", FOLDER)])
def test_an_address_tells_where_a_package_comes_from(address, origin):
    assert of_address(address) == origin


@pytest.mark.parametrize("address, host", [
    ("https://user:password@Nexus.example:8081/x", "nexus.example"), ("//nexus.example/x", "nexus.example"),
    ("git@git.example:team/lib.git", "git.example"), ("github:owner/lib", "github.com"), ("gist:0123", "github.com"),
    ("$NEXUS/simple", "$nexus"), ("file:///opt/lib.whl", None), ("./lib", None)])
def test_an_address_tells_the_host_and_nothing_of_what_is_around_it(address, host):
    assert host_of(address) == host


def test_the_repository_that_an_entry_states_tells_the_host_where_its_key_does_not():
    text = ("lockfileVersion: '9.0'\npackages:\n\n  lib@1.2.0:\n"
            "    resolution: {commit: abc, repo: https://git.corp.example/lib, type: git}\n    version: 1.2.0\n")
    assert npm.parse("pnpm-lock.yaml", text.encode()).elsewhere == [("lib", REPOSITORY, ("git.corp.example",))]
    text = '[[packages]]\nname = "lib"\nvcs = {type = "git", url = "https://git.corp.example/lib.git", commit-id = "a"}\n'
    assert pypi.parse("pylock.toml", text.encode()).elsewhere == [("lib", REPOSITORY, ("git.corp.example",))]


def test_an_address_in_the_place_of_a_name_is_kept_of_nothing_that_is_left_out():
    found = Found()
    for name in ("https://user:secret@example.com/lib", "lib"):
        found.take(REPOSITORY, npm.NpmPackage(name, None, "runtime", None, "yarn.lock"))
    found.drop_unwritable()
    assert (found.left_out, found.elsewhere) == ([("lib", None)], [("lib", REPOSITORY, ())])


@pytest.mark.parametrize("spec, name", [("%40scope%2Flib@^1.0", "@scope/lib"), ("@scope/lib@^1.0", "@scope/lib"), ("lib", "lib")])
def test_a_name_that_is_written_as_in_an_address_is_the_packages(spec, name):
    assert npm.spec_name(spec) == name


# ---- npm ----

def npm_lock(name):
    filename = {"npm": "package-lock.json", "yarn": "yarn.lock", "pnpm": "pnpm-lock.yaml"}[name.split("-")[0]]
    return filename, (LOCKS / name).read_bytes()


@pytest.mark.parametrize("name", ["npm-v3.json", "yarn-v1.lock", "yarn-berry.lock", "pnpm-v6.yaml", "pnpm-v9.yaml"])
def test_every_lock_format_lists_archives_and_names_what_comes_from_repositories(name):
    found = npm.parse(*npm_lock(name))
    assert {(p.name, p.version, p.archive) for p in found.packages} >= {
        ("debug", "2.6.8", False), ("ms", "2.0.0", False), ("xlsx", "0.19.3", True), ("packed-lib", "2.4.1", True)}
    # The project's own folder is neither a component nor missing.
    assert {p.name for p in found.packages}.isdisjoint({"is-odd", "kind-of", "own-folder"})
    assert dict(found.left_out) == ({"is-odd": "3.0.1"} if name == "pnpm-v6.yaml" else
                                    {"is-odd": "3.0.1", "kind-of": "6.0.3"})


def test_npm_6_states_no_version_for_an_archive_so_it_is_named_as_left_out():
    filename, data = npm_lock("npm-v1.json")
    found = npm.parse(filename, data)
    assert {"xlsx", "packed-lib", "own-folder", "is-odd", "kind-of"}.isdisjoint({p.name for p in found.packages})
    assert sorted(found.left_out) == [("is-odd", None), ("kind-of", None), ("packed-lib", None), ("xlsx", None)]
    # So it is with an address that looks like a registry's.
    stated = {"lib": {"version": "https://npm.example.com/lib/-/lib-1.2.0.tgz"}}
    assert npm.parse(filename, json.dumps({"lockfileVersion": 1, "dependencies": stated}).encode()).left_out == [("lib", None)]


@pytest.mark.parametrize("name", ["npm-v3.json", "yarn-v1.lock", "yarn-berry.lock", "pnpm-v6.yaml", "pnpm-v9.yaml"])
def test_what_brings_an_archive_in_is_told_like_that_of_any_package(name):
    filename, data = npm_lock(name)
    tree = npmtree.read(filename, data, {"": json.loads((LOCKS / "package.json").read_text())})
    told = npmtree.introduced(tree, "xlsx", "0.19.3")
    assert told["direct"] is True and [p["path"] for p in told["paths"]] == [["xlsx@0.19.3"]]
    assert npmtree.introduced(tree, "packed-lib", "2.4.1")["direct"] is True


def test_a_pnpm_archive_is_of_the_scope_its_entry_states():
    filename, data = npm_lock("pnpm-v6.yaml")
    head, entry, rest = data.decode().partition("    name: xlsx")
    text = head + entry + rest.replace("dev: false", "dev: true", 1)
    assert {p.name: p.scope for p in npm.parse(filename, text.encode()).packages} == {
        "debug": "runtime", "ms": "runtime", "is-number": "runtime", "xlsx": "dev", "packed-lib": "runtime"}


@pytest.mark.parametrize("resolution, listed, left_out", [
    ("{tarball: https://files.example.com/lib-1.2.0.tgz}", ["lib"], []),
    # pnpm 10 says so of what a host it knows made of a repository, whatever the address looks like.
    ("{gitHosted: true, tarball: https://files.example.com/lib-1.2.0.tgz}", [], [("lib", "1.2.0")]),
    ("{directory: lib, type: directory}", [], []),
    ("{commit: abc, repo: https://git.example.com/lib, type: git}", [], [("lib", "1.2.0")])])
def test_a_pnpm_entry_is_told_by_its_resolution(resolution, listed, left_out):
    key = "lib@https://files.example.com/lib-1.2.0.tgz"
    text = (f"lockfileVersion: '9.0'\npackages:\n\n  {key}:\n    resolution: {resolution}\n    version: 1.2.0\n\n"
            f"snapshots:\n\n  {key}: {{}}\n")
    found = npm.parse("pnpm-lock.yaml", text.encode())
    assert ([p.name for p in found.packages], found.left_out) == (listed, left_out)


@pytest.mark.parametrize("key, resolution, archive", [
    # pnpm 8 names the registry it would have asked beside an address that is not the registry's.
    ("@cdn.example.com/lib-1.2.0/lib-1.2.0.tgz",
     "{registry: https://registry.npmjs.org/, tarball: https://cdn.example.com/lib-1.2.0/lib-1.2.0.tgz}", True),
    ("npm.example.com/lib/1.2.0",
     "{integrity: sha512-a, registry: https://npm.example.com/, tarball: https://npm.example.com/lib/-/lib-1.2.0.tgz}", False),
    ("npm.example.com/lib/1.2.0", "{integrity: sha512-a, registry: https://npm.example.com/}", False),
    ("/lib/1.2.0", "{integrity: sha512-a}", False), ("/lib@1.2.0", "{integrity: sha512-a}", False)])
def test_a_registry_named_beside_an_address_does_not_make_it_the_registrys(key, resolution, archive):
    text = (f"lockfileVersion: '6.0'\npackages:\n\n  '{key}':\n    resolution: {resolution}\n    name: lib\n"
            "    version: 1.2.0\n    dev: false\n")
    package, = npm.parse("pnpm-lock.yaml", text.encode()).packages
    assert (package.name, package.version, package.archive) == ("lib", "1.2.0", archive)


def test_a_pnpm_package_by_its_version_alone_is_the_registrys_wherever_its_archive_is_kept():
    # pnpm writes the address down when a registry keeps its archives under other names than npm's does.
    text = ("lockfileVersion: '9.0'\npackages:\n\n  lib@1.2.0:\n"
            "    resolution: {integrity: sha512-a, tarball: https://files.example.com/lib-1.2.0.tgz}\n")
    package, = npm.parse("pnpm-lock.yaml", text.encode()).packages
    assert (package.name, package.version, package.archive) == ("lib", "1.2.0", False)


def test_an_archive_installed_beside_its_peers_goes_by_its_version():
    key = "lib@https://files.example.com/lib-1.2.0.tgz"
    text = (f"lockfileVersion: '9.0'\nimporters:\n\n  .:\n    dependencies:\n      lib:\n        specifier: ^1\n"
            f"        version: {key[4:]}(peer@2.0.0)\n\npackages:\n\n  {key}:\n    resolution: {{tarball: {key[4:]}}}\n"
            f"    version: 1.2.0\n\nsnapshots:\n\n  {key}(peer@2.0.0): {{}}\n")
    told_of = npmtree.introduced(npmtree.read("pnpm-lock.yaml", text.encode(), {}), "lib", "1.2.0")
    assert told_of["paths"] == [{"scope": "runtime", "path": ["lib@1.2.0"]}]


def test_a_resolution_on_lines_of_its_own_is_read():
    text = ("lockfileVersion: 5.1\npackages:\n  '@files.example.com/lib-1.2.0.tgz':\n    dev: true\n    name: lib\n"
            "    resolution:\n      tarball: 'https://files.example.com/lib-1.2.0.tgz'\n    version: 1.2.0\n"
            "  /plain/1.0.0:\n    dev: false\n    resolution:\n      integrity: sha512-a\n")
    assert [(p.name, p.version, p.scope, p.archive) for p in npm.parse("pnpm-lock.yaml", text.encode()).packages] == [
        ("lib", "1.2.0", "dev", True), ("plain", "1.0.0", "runtime", False)]


def test_an_offline_mirror_of_yarns_gives_files_by_their_names_alone():
    text = ('left-pad@^1.0.0:\n  version "1.3.0"\n  resolved left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e\n\n'
            '"forked@owner/forked":\n  version "2.0.0"\n  resolved forked.git-a80ee0d831d8d89ed5b2de7b8ee0d1cb1dbf2a5d\n')
    found = npm.parse("yarn.lock", text.encode())
    assert ([(p.name, p.archive) for p in found.packages], found.left_out) == ([("left-pad", False)], [("forked", "2.0.0")])


def test_berrys_patches_and_workspaces_are_still_no_packages_of_their_own():
    text = ('"a@patch:a@npm%3A1.0.0#./a.patch":\n  version: 1.0.0\n'
            '  resolution: "a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0"\n\n'
            '"a@npm:1.0.0":\n  version: 1.0.0\n'
            '  resolution: "a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.com%2Fa.tgz"\n\n'
            '"own@workspace:own":\n  version: 0.0.0-use.local\n  resolution: "own@workspace:own"\n')
    found = npm.parse("yarn.lock", text.encode())
    assert ([(p.name, p.version, p.archive) for p in found.packages], found.left_out) == ([("a", "1.0.0", False)], [])


# ---- Python ----

def told(filename, text):
    found = pypi.parse(filename, text.encode())
    return {(p.name, p.version, p.archive) for p in found.packages}, found.left_out


def test_requirements_by_address():
    assert told("requirements.txt", """
tool @ https://example.com/dl/tool-1.0-py3-none-any.whl#sha256=aaaa
Torch @ https://download.example.com/cu118/torch-2.0.1%2Bcu118-cp310-cp310-linux_x86_64.whl ; python_version < "3.12"
https://user:secret@example.com/dl/Other_Lib-3.1.tar.gz --hash=sha256:aaaa
./wheels/local_one-0.5-py3-none-any.whl
forked @ git+https://github.com/owner/forked.git@v2
-e git+https://github.com/owner/own.git#egg=Own_Name&subdirectory=src
--editable=git+ssh://git@example.com/owner/unnamed.git@main
https://github.com/owner/snapshot/archive/refs/tags/v1.zip
nameless @ https://user:secret@example.com/latest.zip
https://example.com/dl/latest.zip?token=secret
nightly @ https://example.com/dl/nightly-latest.tar.gz
-e .
-e ./own/package
./own/other
.
plain==1.0
""") == ({("tool", "1.0", True), ("torch", "2.0.1+cu118", True), ("other-lib", "3.1", True),
          ("local-one", "0.5", True), ("plain", "1.0", None)},
         [("forked", None), ("own-name", None), ("unnamed", None), ("snapshot", None), ("nameless", None),
          ("latest.zip", None), ("nightly", None)])


@pytest.mark.parametrize("line", [
    "https://user:secret@example.com", "https://user:secret@example.com/", "git+https://user:secret@example.com",
    "git+https://user:secret@example.com@v1", "-e git+ssh://user:secret@example.com:2222",
    "https://user:sec%2Fret@example.com", "https://example.com/a.zip?key=secret", "https://example.com/b.zip#secret"])
def test_what_is_kept_of_an_address_holds_no_password(line):
    kept = repr(told("requirements.txt", line))
    assert "sec" not in kept and "ret" not in kept


def test_a_lock_file_with_an_address_for_a_name_does_not_have_it_shown():
    lock = ("lockfileVersion: 5.4\npackages:\n\n  https://user:secret@example.com/lib.tgz:\n"
            "    resolution: {tarball: https://user:secret@example.com/lib.tgz}\n")
    assert npm.parse("pnpm-lock.yaml", lock.encode()).left_out == []


def test_a_package_going_by_an_address_is_none():
    lock = ("lockfileVersion: 5.4\npackages:\n\n  https://user:secret@example.com/lib.tgz:\n"
            "    resolution: {tarball: https://user:secret@example.com/lib.tgz}\n    version: 1.2.0\n")
    assert npm.parse("pnpm-lock.yaml", lock.encode()).packages == []


@pytest.mark.parametrize("stated, shown", [
    ("https://user:secret@example.com:8443/lib-1.2.0.tgz", "https://example.com:8443/lib-1.2.0.tgz"),
    ("https://secret@example.com/lib-1.2.0.tgz?key=secret#sha512=aa", "https://example.com/lib-1.2.0.tgz#sha512=aa"),
    ("https://user:sec@ret@example.com/@scope/lib-1.2.0.tgz", "https://example.com/@scope/lib-1.2.0.tgz"),
    ("lib@git+https://secret:x-oauth-basic@github.com/owner/lib.git#v1", "lib@git+https://github.com/owner/lib.git#v1"),
    ("git+ssh://git@github.com/owner/lib.git#semver:^1", "git+ssh://github.com/owner/lib.git#semver:^1"),
    ("git@github.com:owner/lib.git", "git@github.com:owner/lib.git"),
    ("npm:@scope/lib@^1.2.0", "npm:@scope/lib@^1.2.0"), (">=1.2.0 <2 || ^3", ">=1.2.0 <2 || ^3")])
def test_an_address_is_shown_without_what_opens_it(stated, shown):
    assert without_credentials(stated) == shown


SECRET = "https://user:secret@files.example.com/lib-1.2.0.tgz?key=secret"
FORK = "git+https://secret@git.example.com/owner/fork.git"


@pytest.mark.parametrize("filename, lock", [
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"lib": SECRET, "fork": FORK}},
        "node_modules/lib": {"version": "1.2.0", "resolved": SECRET},
        "node_modules/fork": {"version": "2.0.0", "resolved": FORK + "#aa", "dependencies": {"lib": SECRET}}}})),
    ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
        "lib": {"version": "1.2.0", "resolved": SECRET},
        "fork": {"version": FORK + "#aa", "requires": {"lib": SECRET}}}})),
    ("yarn.lock", f'# yarn lockfile v1\n\n"lib@{SECRET}":\n  version "1.2.0"\n  resolved "{SECRET}"\n\n'
                  f'other@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    lib "{SECRET}"\n'),
    ("pnpm-lock.yaml", f"lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lib:\n"
                       f"        specifier: {SECRET}\n        version: {SECRET}\n      fork:\n        specifier: {FORK}\n"
                       f"        version: {FORK}#aa\n\npackages:\n\n  lib@{SECRET}:\n"
                       f"    resolution: {{tarball: {SECRET}}}\n    version: 1.2.0\n\n  fork@{FORK}#aa:\n"
                       f"    resolution: {{commit: aa, repo: {FORK}, type: git}}\n    version: 2.0.0\n\n"
                       f"snapshots:\n\n  lib@{SECRET}: {{}}\n\n  fork@{FORK}#aa:\n    dependencies:\n      lib: {SECRET}\n")])
def test_what_brings_a_package_in_shows_no_password(filename, lock):
    manifest = {"dependencies": {"lib": SECRET, "fork": FORK}, "overrides": {"lib": SECRET}, "resolutions": {"lib": SECRET}}
    tree = npmtree.read(filename, lock.encode(), {"": manifest})
    told_of = npmtree.introduced(tree, "lib", "1.2.0")
    assert told_of["required_by"] and told_of["paths"]
    assert "secret" not in json.dumps(told_of)


def test_poetry_uv_pdm_pylock_and_pipfile_by_source():
    poetry = "".join(f'[[package]]\nname = "{kind}"\nversion = "1.0"\n[package.source]\ntype = "{kind}"\n'
                     f'url = "{address}"\n' for kind, address in (
                         ("git", "https://github.com/a/b.git"), ("directory", "own"), ("file", "wheels/file-1.0.whl"),
                         ("url", "https://example.com/url-1.0.whl"), ("legacy", "https://pypi.example.com/simple")))
    assert told("poetry.lock", poetry) == ({("file", "1.0", True), ("url", "1.0", True), ("legacy", "1.0", False)},
                                           [("git", "1.0")])
    uv = "version = 1\n" + "".join(
        f'[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {{ {source} }}\n' for name, source in (
            ("git", 'git = "https://github.com/a/b?rev=1#abc"'), ("url", 'url = "https://example.com/u.whl"'),
            ("path", 'path = "wheels/path-1.0.whl"'), ("directory", 'directory = "own"'),
            ("editable", 'editable = "."'), ("virtual", 'virtual = "."'),
            ("registry", 'registry = "https://pypi.org/simple"')))
    assert told("uv.lock", uv) == ({("url", "1.0", True), ("path", "1.0", True), ("registry", "1.0", False)},
                                   [("git", "1.0")])
    pdm = "".join(f'[[package]]\nname = "{name}"\nversion = "1.0"\n{source}\n' for name, source in (
        ("git", 'git = "https://example.com/d.git"'), ("url", 'url = "https://example.com/u-1.0.whl"'),
        ("wheel", 'path = "./wheels/wheel-1.0.whl"'), ("folder", 'path = "./own"'),
        ("editable", 'path = "./own2"\neditable = true'), ("plain", "")))
    assert told("pdm.lock", pdm) == ({("url", "1.0", True), ("wheel", "1.0", True), ("plain", "1.0", False)},
                                     [("git", "1.0")])
    pylock = ('lock-version = "1.0"\n[[packages]]\nname = "own"\nversion = "1.0"\ndirectory = {path = "."}\n'
              '[[packages]]\nname = "forked"\nvcs = {type = "git", url = "https://example.com/f.git", commit-id = "a"}\n'
              '[[packages]]\nname = "built"\nversion = "1.0"\narchive = {url = "https://example.com/built.whl"}\n'
              '[[packages]]\nname = "unsaid"\narchive = {url = "https://example.com/unsaid.zip"}\n')
    assert told("pylock.toml", pylock) == ({("built", "1.0", True)}, [("forked", None), ("unsaid", None)])
    pipfile = {"default": {"own": {"git": "https://example.com/own.git", "ref": "a"},
                           "folder": {"path": ".", "editable": True},
                           "built": {"file": "https://example.com/built-1.0.whl", "version": "==1.0"},
                           "unsaid": {"file": "https://example.com/unsaid.zip"}, "plain": {"version": "==1.0"},
                           "local": {"path": "./wheels/local-2.0.whl", "version": "==2.0"}}}
    assert told("Pipfile.lock", json.dumps(pipfile)) == (
        {("built", "1.0", True), ("local", "2.0", True), ("plain", "1.0", False)}, [("own", None), ("unsaid", None)])


# ---- a scan ----

def scanned(tmp_path, files, routes=None, **options):
    app = tmp_path / "app"
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    none_found = {"querybatch": lambda m, u, b: {"results": [{} for _ in json.loads(b)["queries"]]}}
    transport = ScriptedTransport(routes or none_found)
    return scan([app], Net(tmp_path / "cache", transport=transport, sleep=lambda s: None),
                Options(licenses=False, **options))


def left_out_warnings(result):
    return [w for w in result["warnings"] if "come from the registry" in w]


def test_a_scan_names_the_packages_it_left_out(tmp_path):
    result = scanned(tmp_path, {
        "web/package-lock.json": npm_lock("npm-v1.json")[1], "web/pnpm-lock.yaml": npm_lock("pnpm-v9.yaml")[1],
        "tool/requirements.txt": "own @ git+https://user:secret@example.com/own.git\n"})
    assert {"pkg:npm/xlsx@0.19.3", "pkg:npm/packed-lib@2.4.1"} <= {c["purl"] for c in result["components"]}
    told_npm, told_python = left_out_warnings(result)
    # xlsx and packed-lib are components, from the other lock file: only what the result holds in no form is named.
    assert told_npm.startswith("2 npm packages do not come from the registry")
    assert "is-odd 3.0.1, kind-of 6.0.3" in told_npm and "xlsx" not in told_npm
    assert "app/web/pnpm-lock.yaml" in told_npm and "app/web/package-lock.json" in told_npm
    assert told_python.startswith("1 Python package does not come from the registry") and "own" in told_python
    assert not any("secret" in w or "://" in w for w in result["warnings"])
    assert {(p["ecosystem"], p["package"], p["version"]) for p in result["outside_registry"]} == {
        ("npm", "is-odd", "3.0.1"), ("npm", "kind-of", "6.0.3"), ("pypi", "own", None)}
    assert next(p for p in result["outside_registry"] if p["package"] == "own")["locations"] == ["app/tool/requirements.txt"]


def test_a_lock_file_of_nothing_but_repositories_was_still_read(tmp_path):
    entries = {f"node_modules/forked-{n:02}": {
        "version": "2.0.0", "resolved": f"git+ssh://git@github.com/someone/forked-{n}.git#abc"} for n in range(40)}
    result = scanned(tmp_path, {"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": entries})})
    assert not any("no packages could be read" in w for w in result["warnings"])
    warning, = left_out_warnings(result)
    assert warning.startswith("40 npm packages") and " and 20 more" in warning
    assert len(result["outside_registry"]) == 40
    assert not any("nothing to identify" in w for w in result["warnings"])


def test_what_an_installed_copy_puts_in_the_result_is_not_named_as_left_out(tmp_path):
    result = scanned(tmp_path, {"package-lock.json": npm_lock("npm-v3.json")[1],
                                "node_modules/is-odd/package.json": '{"name": "is-odd", "version": "3.0.1"}'})
    assert "pkg:npm/is-odd@3.0.1" in {c["purl"] for c in result["components"]}
    warning, = left_out_warnings(result)
    assert "kind-of" in warning and "is-odd" not in warning


@pytest.mark.parametrize("copy, repository", [(None, False), ("1.1.0", False), ("1.1.0", True)])
def test_a_package_that_now_comes_from_a_repository_is_not_fixed_by_the_upgrade_of_an_installed_copy(tmp_path, copy, repository):
    """The environment beside it states the version that the requirement does not, so it is not named as left out. It
    need not be the one that the requirement gets."""
    def delivery(name, asked, version):
        files, notes = {"api/requirements.txt": asked + "\n"}, f"job/lib/python3.11/site-packages/six-{version}.dist-info/"
        if version:
            files[notes + "METADATA"] = f"Metadata-Version: 2.1\nName: six\nVersion: {version}\n"
            if repository:
                files[notes + "direct_url.json"] = json.dumps({"url": "https://example.com/six", "vcs_info": {"vcs": "git", "commit_id": "a" * 40}})
        return scanned(tmp_path / name, files)
    address = "six @ git+https://example.com/six@main"
    old, new = delivery("old", "six==1.0.0", copy), delivery("new", address, copy and "2.0.0")
    assert became_of(with_finding(old, "pkg:pypi/six@1.0.0"), new) == {("CVE-2026-1", "six"): ("unconfirmed", "not-from-the-registry")}
    assert len(left_out_warnings(new)) == (not copy or repository)
    if copy and not repository:     # It was so before, and the installed copy is what changed.
        old = with_finding(delivery("before", address, copy), "pkg:pypi/six@1.1.0")
        assert became_of(old, new) == {("CVE-2026-1", "six"): ("fixed", "version-changed")}


PACKAGE_LOCK = {"name": "web", "version": "1.0.0", "lockfileVersion": 3}
PNPM_LOCK = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      x:
        specifier: {asked}
        version: {version}
      y:
        specifier: 1.0.0
        version: 1.0.0

packages:

{listed}  y@1.0.0:
    resolution: {{integrity: sha512-bb==}}

snapshots:
{shot}
  y@1.0.0: {{}}
"""
YARN_1 = """# yarn lockfile v1


{x}

y@1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/y/-/y-1.0.0.tgz#bb"
"""
YARN_1_OF_REGISTRY = 'x@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/x/-/x-1.0.0.tgz#aa"'
BERRY = """__metadata:
  version: 8
  cacheKey: 10c0

{x}

"y@npm:1.0.0":
  version: 1.0.0
  resolution: "y@npm:1.0.0"
  checksum: 10c0/bb
  languageName: node
  linkType: hard
"""
BERRY_X = '"x@npm:^{v}":\n  version: {v}\n  resolution: "x@npm:{v}"\n  checksum: 10c0/aa\n  languageName: node\n  linkType: hard'
PIPFILE_LOCK = {"_meta": {"hash": {"sha256": "aa"}, "pipfile-spec": 6, "requires": {}, "sources": []}, "develop": {}}
POETRY_X = '[[package]]\nname = "x"\nversion = "1.0.0"\ndescription = ""\noptional = false\npython-versions = "*"\nfiles = []\n'
POETRY_END = '\n[metadata]\nlock-version = "2.0"\npython-versions = "*"\ncontent-hash = "aa"\n'
UV_X = 'version = 1\n\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = {source}\n'


@pytest.mark.parametrize("name, before, after", [
    *(("requirements.txt", "x==1.0.0\ny==1.0.0\n", line + "\ny==1.0.0\n") for line in (
        "-e ./vendor/x", "./vendor/x", "./vendor/x/", "./vendor/x-1.0.0", "-e file:./vendor/x#egg=x", "x @ file:///srv/app/vendor/x",
        "./vendor/x[more]", "--editable=vendor/python/x", "-e ${ROOT}/vendor/X")),
    ("Pipfile.lock", json.dumps({**PIPFILE_LOCK, "default": {"x": {"hashes": [], "index": "pypi", "version": "==1.0.0"}}}),
     json.dumps({**PIPFILE_LOCK, "default": {"x": {"editable": True, "path": "./vendor/x"}}})),
    ("poetry.lock", POETRY_X + POETRY_END, POETRY_X + 'develop = true\n\n[package.source]\ntype = "directory"\nurl = "vendor/x"\n' + POETRY_END),
    *(("uv.lock", UV_X.format(source='{ registry = "https://pypi.org/simple" }'), UV_X.format(source=source)) for source in (
        '{ directory = "vendor/x" }', '{ editable = "vendor/x" }')),
    ("package-lock.json", json.dumps({**PACKAGE_LOCK, "packages": {"": {"name": "web", "dependencies": {"x": "^1.0.0"}}, "node_modules/x": {
        "version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz", "integrity": "sha512-aa=="}}}),
     json.dumps({**PACKAGE_LOCK, "packages": {"": {"name": "web", "dependencies": {"x": "file:vendor/x"}}, "node_modules/x": {
         "resolved": "vendor/x", "link": True}, "vendor/x": {"version": "1.0.0"}}})),
    ("package-lock.json", json.dumps({**PACKAGE_LOCK, "lockfileVersion": 1, "requires": True, "dependencies": {"x": {
        "version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz", "integrity": "sha512-aa=="}}}),
     json.dumps({**PACKAGE_LOCK, "lockfileVersion": 1, "requires": True, "dependencies": {"x": {"version": "file:vendor/x"}}})),
    ("yarn.lock", YARN_1.format(x=YARN_1_OF_REGISTRY), YARN_1.format(x='"x@file:./vendor/x":\n  version "1.0.0"')),
    ("yarn.lock", YARN_1.format(x=YARN_1_OF_REGISTRY), YARN_1.format(x='"x@link:./vendor/x":\n  version "0.0.0"\n  uid ""')),
    *(("yarn.lock", BERRY.format(x=BERRY_X.format(v="1.0.0")), BERRY.format(
        x=f'"x@{kind}:./vendor/x::locator=web%40workspace%3A.":\n  version: 0.0.0-use.local\n  resolution: "x@{kind}:./vendor/x::locator=web%40workspace%3A."\n'
          "  languageName: node\n  linkType: soft")) for kind in ("portal", "link")),
    ("pnpm-lock.yaml", PNPM_LOCK.format(asked="^1.0.0", version="1.0.0", listed="  x@1.0.0:\n    resolution: {integrity: sha512-aa==}\n\n",
                                        shot="\n  x@1.0.0: {}\n"),
     PNPM_LOCK.format(asked="link:vendor/x", version="link:vendor/x", listed="", shot="")),
    ("pnpm-lock.yaml", PNPM_LOCK.format(asked="^1.0.0", version="1.0.0", listed="  x@1.0.0:\n    resolution: {integrity: sha512-aa==}\n\n",
                                        shot="\n  x@1.0.0: {}\n"),
     PNPM_LOCK.format(asked="file:vendor/x", version="file:vendor/x", listed="  x@file:vendor/x:\n    resolution: {directory: vendor/x, type: directory}\n\n",
                      shot="\n  x@file:vendor/x: {}\n"))])
def test_a_package_that_now_comes_from_a_folder_of_the_project_is_not_fixed(tmp_path, name, before, after):
    """Whoever keeps a copy of a package keeps its flaws. The folder is a part of the project, so no warning names it."""
    old, new = (scanned(tmp_path / at, {name: text}) for at, text in (("old", before), ("new", after)))
    ecosystem = "npm" if name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") else "pypi"
    assert "x" in {c["name"] for c in old["components"]} and "x" not in {c["name"] for c in new["components"]}
    assert old["from_a_folder"] == [] and new["from_a_folder"] == [{"ecosystem": ecosystem, "package": "x", "locations": [f"app/{name}"]}]
    assert left_out_warnings(new) == [] and not any(name in w for w in new["warnings"])
    assert became_of(with_finding(old, f"pkg:{ecosystem}/x@1.0.0"), new) == {("CVE-2026-1", "x"): ("unconfirmed", "not-from-the-registry")}


@pytest.mark.parametrize("before, after, told_as", [
    # pip learns the name of what is in a folder or a repository, and what that requires, when it builds it.
    *(("", line, ("unconfirmed", "not-from-the-registry")) for line in (
        "-e ./vendor/x-src", "./libs/ours", "git+https://github.com/example/x-fork@v1", "ours @ git+https://github.com/example/ours")),
    # As it was when x was stated beside it.
    *((line, line, ("fixed", "component-removed")) for line in ("-e ./vendor/x-src", "git+https://github.com/example/x-fork@v1")),
    ("", "-e .", ("fixed", "component-removed"))])
def test_what_a_list_has_from_elsewhere_now_may_be_or_bring_in_what_is_gone_from_it(tmp_path, before, after, told_as):
    beside = {"job/requirements.txt": "z==1.0.0\n"}
    old = with_finding(scanned(tmp_path / "old", {"requirements.txt": f"x==1.0.0\ny==1.0.0\n{before}\n", **beside}), "pkg:pypi/x@1.0.0")
    new = {"requirements.txt": f"y==1.0.0\n{after}\n", **beside}
    assert became_of(old, scanned(tmp_path / "new", new)) == {("CVE-2026-1", "x"): told_as}
    # In the list of another project it is that one's.
    new = {"requirements.txt": f"y==1.0.0\n{before}\n", "job/requirements.txt": f"z==1.0.0\n{after}\n"}
    assert became_of(old, scanned(tmp_path / "beside", new)) == {("CVE-2026-1", "x"): ("fixed", "component-removed")}


def test_yarn_has_a_link_to_a_folder_in_no_lock_file(tmp_path):
    def files(asked, lock):
        return {"package.json": json.dumps({"name": "web", "dependencies": {"x": asked, "y": "1.0.0"}}), "yarn.lock": YARN_1.format(x=lock)}
    old, new = scanned(tmp_path / "old", files("^1.0.0", YARN_1_OF_REGISTRY)), scanned(tmp_path / "new", files("link:vendor/x", ""))
    assert new["from_a_folder"] == [{"ecosystem": "npm", "package": "x", "locations": ["app/package.json"]}]
    assert became_of(with_finding(old, "pkg:npm/x@1.0.0"), new) == {("CVE-2026-1", "x"): ("unconfirmed", "not-from-the-registry")}


def test_an_installed_copy_of_a_folder_of_the_project_is_one(tmp_path):
    def installed(version, **direct_url):
        base = f"env/lib/python3.12/site-packages/x-{version}.dist-info"
        return {f"{base}/METADATA": f"Metadata-Version: 2.1\nName: x\nVersion: {version}\n", f"{base}/INSTALLER": "pip\n",
                **({f"{base}/direct_url.json": json.dumps(direct_url)} if direct_url else {})}
    old = with_finding(scanned(tmp_path / "old", installed("1.0.0")), "pkg:pypi/x@1.0.0")
    new = scanned(tmp_path / "new", installed("1.0.0", url="file:///src/vendor/x", dir_info={"editable": True}))
    assert [entry["package"] for entry in new["from_a_folder"]] == ["x"]
    assert became_of(old, new) == {("CVE-2026-1", "x"): ("unconfirmed", "not-from-the-registry")}


def test_a_patch_on_a_package_of_the_registrys_is_no_folder_of_the_project(tmp_path):
    patched = BERRY_X.format(v="2.0.0") + ('\n\n"x@patch:x@npm%3A2.0.0#~/.yarn/patches/x-npm-2.0.0-aa.patch":\n  version: 2.0.0\n'
        '  resolution: "x@patch:x@npm%3A2.0.0#~/.yarn/patches/x-npm-2.0.0-aa.patch::version=2.0.0&hash=aa"\n  checksum: 10c0/cc\n'
        "  languageName: node\n  linkType: hard")
    old = with_finding(scanned(tmp_path / "old", {"yarn.lock": BERRY.format(x=BERRY_X.format(v="1.0.0"))}), "pkg:npm/x@1.0.0")
    new = scanned(tmp_path / "new", {"yarn.lock": BERRY.format(x=patched)})
    assert new["from_a_folder"] == []
    assert became_of(old, new) == {("CVE-2026-1", "x"): ("fixed", "version-changed")}


def test_the_projects_own_folder_and_one_that_was_there_before_say_nothing(tmp_path):
    def delivery(name, version):
        return scanned(tmp_path / name, {"requirements.txt": f"-e .\n.\n./\n..\n-e .[more]\nsix=={version}\n", "job/requirements.txt": "./vendor/six\n"})
    old, new = delivery("old", "1.0.0"), delivery("new", "2.0.0")
    assert new["from_a_folder"] == [{"ecosystem": "pypi", "package": "six", "locations": ["app/job/requirements.txt"]}]
    assert became_of(with_finding(old, "pkg:pypi/six@1.0.0"), new) == {("CVE-2026-1", "six"): ("fixed", "version-changed")}


def test_a_wheel_beside_the_project_is_one_with_extras_too(tmp_path):
    result = scanned(tmp_path, {"requirements.txt": "./wheels/x-1.0.0-py3-none-any.whl[more]\n"})
    assert [(c["name"], c["version"]) for c in result["components"]] == [("x", "1.0.0")]


def test_a_wheel_kept_beside_an_images_build_is_taken_for_the_registrys():
    def origin(address):
        return pypi.installed_from({"direct_url.json": json.dumps({"url": address, "archive_info": {}}).encode()})
    assert origin("file:///wheels/demo-1.0-py3-none-any.whl") == REGISTRY
    assert origin("https://files.example.com/demo-1.0-py3-none-any.whl") == ARCHIVE


def test_a_first_partys_own_packages_are_not_named_as_left_out(tmp_path):
    result = scanned(tmp_path, {"package-lock.json": npm_lock("npm-v3.json")[1]}, first_party_npm=("is-", "kind-of"))
    assert left_out_warnings(result) == [] and result["outside_registry"] == []
    result = scanned(tmp_path / "2", {"package-lock.json": npm_lock("npm-v3.json")[1]}, first_party_npm=("is-",))
    assert [p["package"] for p in result["outside_registry"]] == ["kind-of"]


def test_an_installed_python_package_from_a_repository_is_named_and_one_from_a_folder_is_not(tmp_path):
    def installed(name, **direct_url):
        base = f"usr/local/lib/python3.12/site-packages/{name}-1.0.dist-info"
        return {f"{base}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n\n", f"{base}/INSTALLER": "pip\n",
                f"{base}/direct_url.json": json.dumps({"url": "https://user:secret@files.pythonhosted.org/x", **direct_url})}
    result = scanned(tmp_path, {"image.tar": make_image([{
        **installed("forked", vcs_info={"vcs": "git", "commit_id": "a"}), **installed("folder", dir_info={}),
        **installed("built", archive_info={})}])})
    assert [c["name"] for c in result["components"]] == ["built"]
    warning, = left_out_warnings(result)
    assert "forked 1.0" in warning and "folder" not in warning and "secret" not in warning


# ---- advisories whose range OSV leaves without an end ----

def github_advisory(id_, name, *entries):
    """As OSV publishes GitHub's: "< 0.19.3" with no patched version becomes a range without an end, and what the
    advisory says of it is kept aside."""
    return {"id": id_, "modified": "2026-01-01T00:00:00Z", "database_specific": {"severity": "HIGH"}, "affected": [
        {"package": {"ecosystem": "npm", "name": name}, "ranges": [{"type": "SEMVER", "events": events}],
         **({"database_specific": {"last_known_affected_version_range": stated}} if stated else {})}
        for events, stated in entries]}


SHEET = [github_advisory("GHSA-aaaa", "xlsx", ([{"introduced": "0"}], "< 0.19.3")),
         github_advisory("GHSA-bbbb", "xlsx", ([{"introduced": "0"}], "< 0.20.2"))]


def served(records, published):
    """OSV's answers, whose own matching goes by the ranges alone, and the npm registry's."""
    name = records[0]["affected"][0]["package"]["name"]
    hits = {"vulns": [{"id": r["id"], "modified": r["modified"]} for r in records]}
    return {"querybatch": lambda m, u, b: {"results": [hits for _ in json.loads(b)["queries"]]},
            **{f"/vulns/{r['id']}": r for r in records}, "api.osv.dev/v1/query": {"vulns": records},
            f"registry.npmjs.org/{name}": {"versions": {version: {} for version in published}}}


def pnpm(name, version, address=None):
    key = f"{name}@{address or version}"
    resolution = f"tarball: {address}" if address else "integrity: sha512-a"
    return (f"lockfileVersion: '9.0'\npackages:\n\n  {key}:\n    resolution: {{{resolution}}}\n"
            + (f"    version: {version}\n" if address else "") + f"\nsnapshots:\n\n  {key}: {{}}\n")


OPEN = ([{"introduced": "0"}], "< 2.0.0")


@pytest.mark.parametrize("entries, archive, affected", [
    ([OPEN], False, True), ([OPEN], True, False),
    # The advisory goes on where the range ends, or past it; or speaks of what is before it, or of another package.
    ([OPEN, ([{"introduced": "2.0.0"}, {"fixed": "2.2.0"}], None)], False, False),
    ([OPEN, ([{"introduced": "1.5.0"}, {"last_affected": "2.1.0"}], None)], False, False),
    ([OPEN, ([{"introduced": "1.5.0"}, {"fixed": "2.0.0"}], None)], False, False),
    ([OPEN, ([{"introduced": "1.0.0"}, {"fixed": "1.5.0"}], None)], False, True),
    ([OPEN, ([{"introduced": "2.4.0"}], None)], False, False), ([OPEN, ([{"introduced": "2.0.0"}], None)], False, True),
    # A range that has an end keeps to it, and one with none stated aside has none.
    ([([{"introduced": "0"}, {"fixed": "2.6.0"}], "< 2.0.0")], True, True), ([([{"introduced": "0"}], None)], True, True),
    ([([{"introduced": "0"}, {"introduced": "2.1.0"}], "< 2.0.0")], False, True),
    ([([{"introduced": "0"}], "<= 2.0.0")], True, True), ([([{"introduced": "0"}], ["< 2.0.0"])], True, True)])
def test_where_a_range_without_an_end_ends(entries, archive, affected):
    record = github_advisory("GHSA-eeee", "a", *entries)
    record["affected"].append({"package": {"ecosystem": "npm", "name": "b"},
                               "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}]}]})
    assert vulns.affects(record, "npm", "a", "2.3.0", archive) is affected
    assert vulns.past_its_end(record, "npm", "a", "2.3.0", archive) is not affected
    assert vulns.affects(record, "npm", "a", "1.2.0", archive) is True
    record["affected"][0]["database_specific"] = "unread"
    assert vulns.affects(record, "npm", "a", "2.3.0", archive) is True


@pytest.mark.parametrize("version, expected", [
    ("0.18.5", ["GHSA-aaaa", "GHSA-bbbb"]), ("0.19.3", ["GHSA-bbbb"]), ("0.20.3", [])])
def test_an_archive_past_the_versions_an_advisory_names_is_not_affected(tmp_path, version, expected):
    lock = pnpm("xlsx", version, f"https://cdn.example.com/xlsx-{version}.tgz")
    component, = scanned(tmp_path, {"pnpm-lock.yaml": lock}, served(SHEET, ["0.18.5"]))["components"]
    assert (component["name"], component["version"], component["vulnerabilities"]) == ("xlsx", version, expected)
    if expected:
        assert component["upgrade"]["verdict"] == "no-published-fix" and component["upgrade"]["remaining"] == expected


@pytest.mark.parametrize("version, affected", [("11.2.4.jre8", False), ("11.2.3.jre8", True), ("11.2.3.jre17", True)])
def test_the_build_for_an_older_java_has_the_fix_of_its_release(tmp_path, version, affected):
    """GitHub's advisory on Microsoft's driver has it fixed in 11.2.4.jre11, and for OSV 11.2.4.jre8 comes before that."""
    name = "com.microsoft.sqlserver:mssql-jdbc"
    record = {"id": "GHSA-m494-w24q-6f7w", "modified": "2026-01-01T00:00:00Z", "affected": [{
        "package": {"ecosystem": "Maven", "name": name}, "versions": ["11.2.3.jre8", "11.2.3.jre11", "11.2.3.jre17", "11.2.4.jre8"],
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "11.2.0.jre11"}, {"fixed": "11.2.4.jre11"}]}]}]}
    result = scanned(tmp_path, {f"lib/mssql-jdbc-{version}.jar": make_jar(*name.split(":"), version)}, {
        "querybatch": lambda m, u, b: {"results": [{"vulns": [{"id": record["id"], "modified": record["modified"]}]} for _ in json.loads(b)["queries"]]},
        "/vulns/": record, "api.osv.dev/v1/query": {"vulns": [record]}})
    component, = result["components"]
    assert (component["version"], bool(component["vulnerabilities"])) == (version, affected)


@pytest.mark.parametrize("name, introduced, fixed, listed, version, affected", [
    # GitHub's advisories on XStream and on PostgreSQL's driver name the build for one Java, beside which there is one for all.
    ("com.thoughtworks.xstream:xstream", "0", "1.4.14-java7", ["1.4.13", "1.4.13-java7", "1.4.14"], "1.4.14", False),
    ("com.thoughtworks.xstream:xstream", "0", "1.4.14-java7", ["1.4.13", "1.4.13-java7", "1.4.14"], "1.4.13", True),
    ("org.postgresql:postgresql", "9.4.1212.jre6", "42.2.13", ["9.4.1212.jre6", "9.4.1212.jre7", "42.2.12"], "9.4.1212", True),
    ("org.postgresql:postgresql", "9.4.1212.jre6", "42.2.13", ["9.4.1212.jre6", "9.4.1212.jre7", "42.2.12"], "9.4.1211", False)])
def test_a_release_named_by_its_build_for_one_java_is_meant_in_all(name, introduced, fixed, listed, version, affected):
    record = {"id": "GHSA-mw36-7c6c-q4q2", "modified": "2026-01-01T00:00:00Z", "affected": [{
        "package": {"ecosystem": "Maven", "name": name}, "versions": listed,
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}
    assert vulns.affects(vulns.cleaned(record), "maven", name, version) is affected


def test_what_holds_for_an_archive_does_not_for_the_registrys_versions():
    advice = upgrades.advise("npm", "xlsx", "0.19.3", SHEET, upgrades.Listing(["0.18.5", "0.21.0"]), archive=True)
    assert (advice["verdict"], advice["target"], advice["remaining"]) == ("no-published-fix", None, ["GHSA-bbbb"])


def test_one_version_from_the_registry_and_from_an_archive_is_read_as_the_registrys(tmp_path):
    component, = scanned(tmp_path, {"a/pnpm-lock.yaml": pnpm("xlsx", "0.20.3", "https://cdn.example.com/xlsx-0.20.3.tgz"),
                                    "b/pnpm-lock.yaml": pnpm("xlsx", "0.20.3")}, served(SHEET, ["0.20.3"]))["components"]
    assert component["vulnerabilities"] == ["GHSA-aaaa", "GHSA-bbbb"]


def test_a_version_of_the_registry_stays_affected_where_an_advisory_names_no_fix(tmp_path):
    # GitHub knows no patched version of some whose later ones are not safe either: the registry has this one, and
    # nothing in the advisory speaks of it.
    advisory = github_advisory("GHSA-cccc", "sandbox", ([{"introduced": "0"}], "< 1.0.0"))
    component, = scanned(tmp_path, {"pnpm-lock.yaml": pnpm("sandbox", "2.0.0")},
                         served([advisory], ["0.9.0", "2.0.0"]))["components"]
    assert component["vulnerabilities"] == ["GHSA-cccc"]


NUXT = github_advisory("GHSA-dddd", "nuxt", ([{"introduced": "3.0.0"}], "< 4.0.0"),
                       ([{"introduced": "4.0.0"}, {"fixed": "4.6.4"}], None))


@pytest.mark.parametrize("version, affected", [("3.21.0", True), ("4.6.3", True), ("4.6.4", False)])
def test_a_range_ends_where_the_advisory_goes_on_to_the_next_line(tmp_path, version, affected):
    component, = scanned(tmp_path, {"pnpm-lock.yaml": pnpm("nuxt", version)},
                         served([NUXT], ["3.21.0", "4.6.3", "4.6.4"]))["components"]
    assert component["vulnerabilities"] == (["GHSA-dddd"] if affected else [])
    if affected:
        assert component["upgrade"]["target"] == "4.6.4"


@pytest.mark.parametrize("version, events, listed, affected", [
    ("4.0.0", [{"introduced": "0"}], [], False),
    ("4.0.0-alpha.1", [{"introduced": "0"}], [], True),
    # Not the range that "< 4.0.0" is about: what the entry says beside it stands.
    ("5.0.0", [{"introduced": "5.0.0"}], [], True),
    ("5.0.0", [], ["5.0.0"], True),
])
def test_only_a_range_that_starts_before_the_end_is_ended(version, events, listed, affected):
    record = github_advisory("GHSA-eeee", "lib", (events, "< 4.0.0"))
    record["affected"][0]["versions"] = listed
    if not events:
        record["affected"][0]["ranges"] = []
    assert vulns.affects(record, "npm", "lib", version, archive=True) is affected
    assert vulns.past_its_end(record, "npm", "lib", version, archive=True) is not affected


@pytest.mark.parametrize("name, text", [
    ("package-lock.json", json.dumps({"packages": {"node_modules/lib": {
        "version": "1.0.0", "resolved": "https://a" + "/api/v4/projects/" * 40_000}}})),
    ("pnpm-lock.yaml", f"packages:\n\n  lib@1.0.0:\n    resolution: {{tarball: a{' ' * 80_000}b}}\n"),
    ("pnpm-lock.yaml", f"packages:\n\n  ? lib@1.0.0{' ' * 80_000}b\n  : resolution: {{integrity: a}}\n"),
])
def test_a_line_made_to_be_slow_is_read_at_once(name, text):
    start = time.monotonic()
    npm.parse(name, text.encode())
    assert time.monotonic() - start < 3     # by a pattern that tries every pair of places: 15 seconds and more


@pytest.mark.parametrize("key", [
    "registry.corp.example/lib/1.2.0", "registry.corp.example/lib@1.2.0", "registry.corp.example:8443/lib/1.2.0_react@18.0.0",
    "registry.corp.example/@scope/lib@1.2.0(react@18.0.0)", "/lib@1.2.0", "lodash.merge/1.2.0", "/@scope/lib/1.2.0"])
def test_a_pnpm_key_names_the_package_after_the_registry_it_is_from(key):
    """pnpm states the name beside a key with a registry in it; another tool that writes its lock files may not."""
    text = f"lockfileVersion: 5.4\npackages:\n\n  {key}:\n    resolution: {{integrity: sha512-a}}\n"
    found = npm.parse("pnpm-lock.yaml", text.encode())
    name = "@scope/lib" if "@scope" in key else "lodash.merge" if "merge" in key else "lib"
    assert ([(p.name, p.version) for p in found.packages], found.problem) == ([(name, "1.2.0")], None)


def test_an_entry_whose_name_is_no_packages_is_a_problem_of_the_file():
    entries = {"node_modules/a b": {"version": "1.0.0"}, "node_modules/c": {"version": "1.0.0"}}
    found = npm.parse("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": entries}).encode())
    assert [p.name for p in found.packages] == ["c"] and found.problem == "has an entry whose name or version is no package's"


FORK = "git+https://example.com/fork.git"
INSTALLED = "Metadata-Version: 2.1\nName: lib\nVersion: 1.0.0\n\n"


@pytest.mark.parametrize("ours, version, theirs, own_places", [
    ({"requirements.txt": f"lib @ {FORK}\n"}, None, {"venv/lib/python3.11/site-packages/lib-1.0.0.dist-info/METADATA": INSTALLED}, ("a/", "", "a/tools/")),
    ({"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"node_modules/lib": {"version": "1.0.0", "resolved": FORK + "#abc"}}})},
     "1.0.0", {"node_modules/lib/package.json": '{"name": "lib", "version": "1.0.0"}'}, ("a/", "")),
    ({"package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"lib": {"version": FORK + "#abc"}}})},
     None, {"node_modules/lib/package.json": '{"name": "lib", "version": "1.0.0"}'}, ("a/", ""))])
def test_another_projects_copy_says_nothing_of_a_package_from_a_repository(tmp_path, ours, version, theirs, own_places):
    """Of two projects one uses a fork, and the other the registry's package of that name."""
    def left_out(at, place):
        files = {place + name: text for name, text in theirs.items()}
        return scanned(at, {**files, **{f"a/{name}": text for name, text in ours.items()}})["outside_registry"]
    assert [(p["package"], p["version"], len(p["locations"])) for p in left_out(tmp_path, "b/")] == [("lib", version, 1)]
    for number, place in enumerate(own_places):
        assert left_out(tmp_path / str(number), place) == [], place


def test_a_version_one_project_states_is_not_said_of_anothers(tmp_path):
    stated = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/lib": {"version": "1.0.0", "resolved": FORK + "#abc"}}})
    unstated = json.dumps({"lockfileVersion": 1, "dependencies": {"lib": {"version": FORK + "#abc"}}})
    result = scanned(tmp_path, {"a/package-lock.json": stated, "b/package-lock.json": unstated})
    assert [(p["version"], p["locations"]) for p in result["outside_registry"]] == [
        (None, ["app/b/package-lock.json"]), ("1.0.0", ["app/a/package-lock.json"])]


def test_a_system_wide_copy_in_an_image_answers_for_the_application_in_it(tmp_path):
    result = scanned(tmp_path, {"image.tar": make_image([{
        "app/requirements.txt": f"six @ {FORK}\n", "usr/local/lib/python3.11/site-packages/six-1.0.0.dist-info/METADATA": INSTALLED.replace("lib", "six")}])})
    assert [c["name"] for c in result["components"]] == ["six"] and result["outside_registry"] == []


WHEEL = "https://files.pythonhosted.org/packages/aa/bb/Demo_Lib-1.0.2-py3-none-any.whl#sha256=ab"


@pytest.mark.parametrize("name, text", [
    ("Pipfile.lock", json.dumps({"_meta": {}, "default": {"demo-lib": {"file": WHEEL, "hashes": ["sha256:ab"]}}, "develop": {}})),
    ("pylock.toml", f"lock-version = '1.0'\n[[packages]]\nname = 'demo-lib'\narchive = {{url = '{WHEEL}', hashes = {{sha256 = 'ab'}}}}\n"),
    ("pylock.toml", "lock-version = '1.0'\n[[packages]]\nname = 'demo-lib'\narchive = {path = 'wheels/demo_lib-1.0.2-py3-none-any.whl'}\n")])
def test_the_name_of_a_wheel_states_the_version_a_lock_file_does_not(name, text):
    if name.endswith("toml") and pypi.toml("") is None:
        pytest.skip("Python before 3.11 without tomli")
    found = pypi.parse(name, text.encode())
    assert ([(p.name, p.version) for p in found.packages], found.problem, found.left_out) == ([("demo-lib", "1.0.2")], None, [])
