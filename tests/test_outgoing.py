"""What a scan sends out: the record of it, and the names that stay here."""
import base64
import csv
import hashlib
import io
import json
import sys
import tarfile
import time
import urllib.parse
import zipfile

import pytest

from binwitness import archive, comparison, gate, maven, outgoing, pypi, registries, upgrades
from binwitness.localdb import LocalDb
from binwitness.net import Net, NetError
from binwitness.outgoing import Named, Own, names_in
from binwitness.output import render_summary, why_no_license, write_all
from binwitness.registries import KeptBack, Sighting
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, Served, make_class, make_image, make_jar, make_tar, make_zip
from test_localdb import fetcher
from test_not_read import asar_of_links, folder_of_links, image_of_links, tar_of_links, zip_of_links

PUBLIC, CORP = "registry.npmjs.org", "npm.corp.example"


def lock(packages, host=PUBLIC):
    """A package-lock.json of (name, version), each from ``host`` or from the one that stands third."""
    return json.dumps({"name": "shop", "version": "1.0.0", "lockfileVersion": 3, "packages": {
        "": {"name": "shop", "version": "1.0.0", "dependencies": {name: version for name, version, *_ in packages}},
        **{f"node_modules/{name}": {"version": version, "integrity": "sha512-a",
                                    "resolved": f"https://{at[0] if at else host}/{name}/-/{name.rpartition('/')[2]}-{version}.tgz"}
           for name, version, *at in packages}}})


def advisory(id_, ecosystem, name, fixed="99.0.0", **more):
    return {"id": id_, "modified": "2026-01-01T00:00:00Z", "summary": f"Flaw in {name}", "database_specific": {"severity": "HIGH"}, **more,
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "SEMVER" if ecosystem == "npm" else "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


ADVISORIES = [advisory("GHSA-lodash", "npm", "lodash"), advisory("GHSA-django", "PyPI", "django")]


def osv(records=ADVISORIES):
    by_name = {record["affected"][0]["package"]["name"]: record for record in records}

    def batch(method, url, body):
        asked = [query["package"]["name"] for query in json.loads(body)["queries"]]
        return {"results": [{"vulns": [{"id": by_name[name]["id"], "modified": "2026-01-01T00:00:00Z"}]} if name in by_name else {}
                            for name in asked]}
    return {"querybatch": batch, "/v1/query": {}, **{f"/vulns/{record['id']}": record for record in records}}


def scanned(tmp_path, files, db=None, routes=None, out=None, **options):
    """(result, what was sent)."""
    app = tmp_path / "app"
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    transport = ScriptedTransport(osv() if routes is None else routes)
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
    result = scan([app], Net(tmp_path / "cache", transport=transport, sleep=lambda s: None), Options(**options), log=lambda m: None, db=db,
                  files_dir=out)
    return result, [f"{method} {urllib.parse.unquote(url)} {(body or b'').decode()}" for method, url, body in transport.calls]


def mentions(sent, *names):
    return [request for request in sent if any(name in request for name in names)]


def named(result):
    return {item["name"] for item in result["components"]}


def incomplete(result):
    return result["summary"]["incomplete"]


# ---- the hosts of lock files and requirements ----

def test_a_package_that_only_a_host_with_nothing_public_has_is_taken_for_the_deliverers_own(tmp_path):
    result, sent = scanned(tmp_path, {"package-lock.json": lock([("corp-billing", "1.0.0", CORP), ("lodash", "4.17.20")])})
    assert not mentions(sent, "corp-billing", CORP) and mentions(sent, "lodash")
    assert named(result) == {"lodash"} and "names_not_sent" not in incomplete(result)
    assert result["kept_back"] == [{"ecosystem": "npm", "package": "corp-billing", "version": "1.0.0", "hosts": [CORP], "status": "own",
                                    "locations": ["app/package-lock.json"]}]
    assert f"1 npm package from {CORP} not looked up" in render_summary(result)


def test_one_from_a_host_that_has_public_packages_as_well_is_said_to_be_not_checked(tmp_path):
    files = {"package-lock.json": lock([("corp-billing", "1.0.0"), ("lodash", "4.17.20")], CORP)}
    result, sent = scanned(tmp_path, files)
    assert not mentions(sent, "corp-billing", CORP)
    assert named(result) == {"corp-billing", "lodash"} and incomplete(result)["names_not_sent"] == 1
    assert "vulnerabilities_not_checked" not in incomplete(result)
    held = {item["name"]: item["vulnerabilities_checked"] if "vulnerabilities_checked" in item else True for item in result["components"]}
    assert held == {"corp-billing": False, "lodash": True}
    assert [entry["status"] for entry in result["kept_back"]] == ["not-checked"]
    told = render_summary(result)
    assert "--public-mirror" in told and "--first-party-npm" in told and CORP in told
    assert not any(CORP in warning for warning in result["warnings"])
    assert gate.evaluate(gate.Switches(severity="critical"), result)["exit_status"] == gate.CANNOT_TELL


def test_a_host_said_to_have_public_packages_only_is_asked_about_in_full(tmp_path):
    files = {"package-lock.json": lock([("corp-billing", "1.0.0"), ("lodash", "4.17.20")], CORP)}
    result, sent = scanned(tmp_path, files, public_mirrors=(CORP,))
    assert mentions(sent, "corp-billing") and not mentions(sent, CORP)
    assert result["kept_back"] == [] and "names_not_sent" not in incomplete(result)


def test_the_public_packages_of_a_mirror_have_the_findings_they_have_from_the_registry(tmp_path):
    packages = [("lodash", "4.17.20"), ("express", "4.17.1"), ("ms", "2.0.0")]
    one, _ = scanned(tmp_path / "public", {"package-lock.json": lock(packages)})
    other, _ = scanned(tmp_path / "mirror", {"package-lock.json": lock(packages, CORP)})
    assert one["vulnerabilities"] and one["vulnerabilities"] == other["vulnerabilities"] and one["components"] == other["components"]


@pytest.mark.parametrize("host", ["github.com", "gitlab.com", "bitbucket.org", "codeload.github.com", "raw.githubusercontent.com"])
def test_from_a_host_that_everybody_shares_nothing_follows(host):
    kept = KeptBack([Sighting("npm", "corp-billing", "1.0.0", (host,), "a")])
    assert kept.names == {("npm", "corp-billing")} and not kept.own


def test_a_package_that_a_public_registry_has_too_is_public():
    kept = KeptBack([Sighting("npm", "some-odd-name", "1.0.0", (CORP,), "a"), Sighting("npm", "some-odd-name", "1.0.0", (PUBLIC,), "b")])
    assert not kept.names


def test_one_that_may_come_from_a_public_registry_just_as_well_is_not_checked():
    kept = KeptBack([Sighting("pypi", "corp-billing", "1.0", ("pypi.corp.example", "pypi.org"), "a")])
    assert kept.names and not kept.own


def test_a_host_that_is_only_named_beside_a_public_registry_passes_on_nothing_for_that():
    kept = KeptBack([Sighting("pypi", "django", "3.2", ("pypi.corp.example", "pypi.org"), "a"), Sighting("pypi", "corp-billing", "1.0", ("pypi.corp.example",), "a")])
    assert kept.own == {("pypi", "corp-billing")}


def test_a_public_host_is_not_among_those_that_a_package_was_kept_back_for():
    both = ("pypi.corp.example", "pypi.org")
    kept = KeptBack([Sighting("pypi", "corp-billing", "1.0", both, "b"), Sighting("pypi", "corp-billing", "1.0", both, "a")])
    entry, = kept.listed(lambda ecosystem: False)
    assert entry["hosts"] == ["pypi.corp.example"] and entry["locations"] == ["a", "b"]


@pytest.mark.parametrize("ecosystem, name", [("npm", "Lodash"), ("npm", "LODASH"), ("pypi", "Django"), ("pypi", "Typing_Extensions"), ("pypi", "typing.extensions")])
def test_a_public_name_is_known_however_it_is_written(ecosystem, name):
    assert registries.is_known(ecosystem, name) and not registries.is_known(ecosystem, f"corp-{name}")


def test_the_names_that_only_lock_files_have_are_known_too():
    from binwitness.npm_lock_names import NPM_LOCK_NAMES
    from binwitness.npm_names import NPM_NAMES
    assert registries.is_known("npm", min(NPM_LOCK_NAMES - NPM_NAMES)) and registries.is_known("npm", min(NPM_NAMES - NPM_LOCK_NAMES))


CORP_INDEX = "https://pypi.corp.example/simple"


@pytest.mark.parametrize("options, hosts", [
    ([], ()), ([("--no-index", "")], ()), ([("--find-links", "./wheels")], ()),
    ([("--index-url", CORP_INDEX)], ("pypi.corp.example",)), ([("--extra-index-url", CORP_INDEX)], ("pypi.corp.example", "pypi.org")),
    ([("--no-index", ""), ("--find-links", CORP_INDEX)], ("pypi.corp.example",)),
    ([("--find-links", CORP_INDEX), ("--find-links", "./wheels")], ("pypi.corp.example", "pypi.org")),
    ([("--no-index", ""), ("--find-links", "https://pypi.org/simple/six")], ("pypi.org",)),
    ([("--index-url", "https://pypi.org/simple")], ("pypi.org",)), ([("--index-url", "https://pypi.org/simple"), ("--find-links", "./wheels")], ())])
def test_the_hosts_that_pip_looks_on(options, hosts):
    assert registries.hosts_of_indexes(options) == hosts


def test_a_mirror_is_known_in_capitals_too():
    assert not KeptBack([Sighting("npm", "corp-billing", "1.0.0", (CORP,), "a")], mirrors=(CORP.upper(),)).names


def test_what_is_told_of_the_packages_kept_back_is_told_by_what_holds_for_them():
    entries = [{"ecosystem": "npm", "package": name, "version": "1", "hosts": [CORP], "status": status, "locations": []}
               for name, status in (("one", registries.OWN), ("two", registries.NOT_CHECKED))]
    for name, status in (("one", registries.OWN), ("two", registries.NOT_CHECKED)):
        line, = registries.told({"kept_back": entries}, status)
        assert line.startswith("1 npm package from") and line.endswith(f": {name}")


def test_why_a_package_is_taken_for_the_deliverers_own_is_told_by_where_it_is_from():
    entry = {"ecosystem": "npm", "package": "corp-billing", "version": "1", "status": registries.OWN, "locations": []}
    [beside], [there] = (registries.told({"kept_back": [{**entry, "hosts": hosts}]}, registries.OWN) for hosts in ([], [CORP]))
    assert "from a folder of the project" in beside and "no public list has the name" in beside
    assert f"from {CORP}" in there and "nothing from there is known as public" in there


def test_an_installed_copy_is_kept_back_with_the_lock_file_that_says_where_it_is_from(tmp_path):
    result, sent = scanned(tmp_path, {
        "package-lock.json": lock([("corp-billing", "1.0.0", CORP)]),
        "node_modules/corp-billing/package.json": json.dumps({"name": "corp-billing", "version": "1.0.0"})})
    assert not mentions(sent, "corp-billing") and not named(result)
    assert any(at.endswith("node_modules/corp-billing/package.json") for at in result["kept_back"][0]["locations"])


GIT = "git+ssh://git@git.corp.example/corp/billing.git#0123"
FROM_ELSEWHERE = [({"version": "1.0.0", "resolved": "file:../corp-billing"}, []), ({"link": True, "resolved": "../corp-billing"}, []),
                  ({"version": "1.0.0", "resolved": GIT}, ["git.corp.example"])]


def with_installed_copy(entry, **more):
    entries = {"node_modules/corp-billing": entry, "node_modules/lodash": {
        "version": "4.17.20", "resolved": f"https://{PUBLIC}/lodash/-/lodash-4.17.20.tgz"}}
    return {"package-lock.json": json.dumps({"name": "shop", "lockfileVersion": 3, "packages": {"": {"name": "shop"}, **entries}}),
            "node_modules/corp-billing/package.json": json.dumps({"name": "corp-billing", "version": "1.0.0"}), **more}


@pytest.mark.parametrize("entry, hosts", FROM_ELSEWHERE)
def test_an_installed_copy_of_what_the_lock_file_has_from_elsewhere_is_kept_back(tmp_path, entry, hosts):
    """A folder or a repository makes no component, but tells where the copy that is installed is from."""
    result, sent = scanned(tmp_path, with_installed_copy(entry))
    assert not mentions(sent, "corp-billing") and named(result) == {"lodash"} and "names_not_sent" not in incomplete(result)
    assert [(entry["status"], entry["hosts"]) for entry in result["kept_back"]] == [("own", hosts)]
    assert f"1 npm package from {hosts[0] if hosts else 'a folder of the project'} not looked up (taken for your own" in render_summary(result)


@pytest.mark.parametrize("entry, more", [
    ({"version": "1.0.0", "resolved": "git+ssh://git@github.com/corp/billing.git#0123"}, {}),       # a host that all share
    (FROM_ELSEWHERE[0][0], {"b/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {      # another project asks a registry for it
        "node_modules/corp-billing": {"version": "1.0.0"}}})})], ids=["shared host", "asked for elsewhere"])
def test_one_that_may_be_public_all_the_same_is_said_to_be_not_checked(tmp_path, entry, more):
    result, sent = scanned(tmp_path, with_installed_copy(entry, **more))
    assert not mentions(sent, "corp-billing") and incomplete(result)["names_not_sent"] == 1
    assert {entry["status"] for entry in result["kept_back"]} == {"not-checked"}
    assert "their names are on no public list, so they were not sent" in render_summary(result)


def test_a_changed_copy_of_a_public_package_leaves_the_installed_one_checked_and_its_host_a_private_one(tmp_path):
    fork = {"version": "4.17.1", "resolved": "git+ssh://git@git.corp.example/corp/express.git#0123"}
    entries = {"node_modules/express": fork, "node_modules/corp-billing": {"version": "1.0.0", "resolved": GIT}}
    copies = {f"node_modules/{name}/package.json": json.dumps({"name": name, "version": version})
              for name, version in (("express", "4.17.1"), ("corp-billing", "1.0.0"))}
    result, sent = scanned(tmp_path, {"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": entries}), **copies})
    assert mentions(sent, "express") and not mentions(sent, "corp-billing")
    assert [(entry["package"], entry["status"]) for entry in result["kept_back"]] == [("corp-billing", "own")]


@pytest.mark.parametrize("alias, resolved", [("ui@npm:%40corp%2Fsecret@^1.0.0", "%40corp%2Fsecret"), ("ui@npm:@corp%2fsecret@^1.0.0", "@corp%2fsecret")])
def test_a_name_that_is_written_as_in_an_address_is_told_for_the_deliverers_own(tmp_path, alias, resolved):
    text = (f'# yarn lockfile v1\n\n\n"{alias}":\n  version "1.2.0"\n  resolved "https://{PUBLIC}/{resolved}/-/secret-1.2.0.tgz#abc"\n'
            f'\nlodash@^4.17.0:\n  version "4.17.20"\n  resolved "https://{PUBLIC}/lodash/-/lodash-4.17.20.tgz#abc"\n')
    result, sent = scanned(tmp_path, {"yarn.lock": text}, first_party_npm=("@corp/",))
    assert not mentions(sent, "corp", "secret") and named(result) == {"lodash"}


@pytest.mark.parametrize("breaks", [", ", ",\n      ", ",\n        "])
def test_the_host_in_a_pnpm_lock_file_is_read_however_it_is_formatted(tmp_path, breaks):
    text = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      corp-billing:\n        specifier: ^1.0.0\n        version: 1.0.0\n\n"
            f"packages:\n\n  corp-billing@1.0.0:\n    resolution: {{integrity: sha512-a{breaks}tarball: https://{CORP}/corp-billing/-/corp-billing-1.0.0.tgz}}\n"
            "    engines: {node: '>=8'}\n\nsnapshots:\n\n  corp-billing@1.0.0: {}\n")
    result, sent = scanned(tmp_path, {"pnpm-lock.yaml": text})
    assert not mentions(sent, "corp-billing") and [entry["hosts"] for entry in result["kept_back"]] == [[CORP]]


# ---- requirements ----

@pytest.mark.parametrize("options, status", [
    ("--index-url https://pypi.corp.example/simple\n", "own"),
    ("-i https://pypi.corp.example/simple\n", "own"),
    ("--index-url https://pypi.corp.example/simple\ndjango==3.2.0\n", "not-checked"),
    ("--extra-index-url https://pypi.corp.example/simple\n", "not-checked"),
    ("", None), ("--index-url https://pypi.org/simple\n", None)])
def test_the_options_of_a_requirements_file_tell_where_its_packages_are_from(tmp_path, options, status):
    result, sent = scanned(tmp_path, {"requirements.txt": f"{options}corp-billing==1.0\n"})
    assert [entry["status"] for entry in result["kept_back"]] == ([status] if status else [])
    assert bool(mentions(sent, "corp-billing")) is (status is None) and not mentions(sent, "corp.example")


@pytest.mark.parametrize("files", [
    {"requirements.txt": "--index-url https://pypi.corp.example/simple\n-r requirements-base.txt\n", "requirements-base.txt": "corp-billing==1.0\n"},
    {"requirements.txt": "-r requirements-base.txt\ncorp-billing==1.0\n", "requirements-base.txt": "--index-url https://pypi.corp.example/simple\n"},
    # Two files that take each other in are one run.
    {"requirements.txt": "-r requirements-b.txt\ncorp-billing==1.0\n",
     "requirements-b.txt": "-r requirements.txt\n--index-url https://pypi.corp.example/simple\n"}])
def test_an_index_holds_for_all_the_files_that_pip_reads_together(tmp_path, files):
    result, sent = scanned(tmp_path, files)
    assert [entry["status"] for entry in result["kept_back"]] == ["own"] and not mentions(sent, "corp-billing")


SITE = "venv/lib/python3.12/site-packages/corp_billing-1.0.dist-info/"
COPY = {SITE + "METADATA": "Metadata-Version: 2.1\nName: Corp-Billing\nVersion: 1.0\n\n", SITE + "RECORD": ""}


@pytest.mark.parametrize("asked, hosts, status", [
    ("--index-url https://pypi.corp.example/simple\nCorp_Billing>=1.0\n", ["pypi.corp.example"], "own"),
    ("corp-billing @ git+ssh://git@git.corp.example/corp/billing.git\n", ["git.corp.example"], "own"),
    ("./vendor/corp-billing\n", [], "own"), ("--extra-index-url https://pypi.corp.example/simple\ncorp-billing\n", ["pypi.corp.example"], "not-checked")])
def test_what_a_requirement_without_a_version_says_holds_for_the_installed_copy(tmp_path, asked, hosts, status):
    result, sent = scanned(tmp_path, {"requirements.txt": asked, **COPY})
    assert not mentions(sent, "corp-billing", "corp_billing", "Corp")
    assert [(entry["package"], entry["hosts"], entry["status"]) for entry in result["kept_back"]] == [("corp-billing", hosts, status)]


def test_an_installed_copy_that_no_file_says_more_of_is_looked_up(tmp_path):
    result, sent = scanned(tmp_path, {"requirements.txt": "corp-billing>=1.0\n", **COPY})
    assert mentions(sent, "corp-billing") and result["kept_back"] == []


INDEX = "--index-url https://pypi.corp.example/simple\n"
TAKEN_IN = [
    {"requirements.txt": "-r base.txt\n", "base.txt": INDEX + "corp-billing==1.0\n"},
    {"requirements.txt": INDEX + "-r base.txt\n", "base.txt": "corp-billing==1.0\n"},
    {"requirements.txt": "-c constraints.txt\ncorp-billing\n", "constraints.txt": INDEX + "corp-billing==1.0\n"},
    {"requirements.txt": "-c constraints.txt\ncorp-billing==1.0\n", "constraints.txt": INDEX + "corp-ledger<2\n"},
    {"requirements.txt": INDEX + "-c constraints.txt\n", "constraints.txt": "corp-billing==1.0\n"},
    # Whatever it is called, and wherever it lies.
    *({"requirements.txt": f"-r {name}\n", name: INDEX + "corp-billing==1.0\n"} for name in (
        "common.in", "pins", "base.pip", "a/packages.list", "etc/pip.cfg", "zz.txt", "Base.TXT", "requirements.in", "requirements.dev", "base-3.12", "limits.ini", "requirements/apt-packages.txt",
        # By the extension of another kind of file too: pip goes by none.
        "base.md", "base.twig", "base.cshtml", "base.json", "base.po", "base.py", "base.png", "base.jar", "base.zip")),
    {"deploy/requirements.txt": "--requirement=../base/all.txt\n", "base/all.txt": INDEX + "corp-billing==1.0\n"},
    # One takes in the next.
    {"requirements.txt": "-r one\n", "one": "-r two.txt\n", "two.txt": "-c three.in\ncorp-billing==1.0\n", "three.in": INDEX},
    {"requirements.txt": "-r one\ncorp-billing==1.0\n", "one": "-r two.txt\n", "two.txt": "# nothing but\n" + INDEX},
    # Lines that go on.
    {"requirements.txt": INDEX + "-r base.txt\n", "base.txt": "corp-billing \\\n==1.0\n"},
    {"requirements.txt": "-r base.txt\n", "base.txt": "corp-billing \\\n    ==1.0\n--index-url \\\n    https://pypi.corp.example/simple\n"},
    {"requirements.txt": "-r \\\n  pins\n", "pins": INDEX + "corp-billing==1.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"}]


@pytest.mark.parametrize("packed", ["", "zip", "tar", "image"])
@pytest.mark.parametrize("files", TAKEN_IN)
def test_a_file_that_a_requirements_file_takes_in_is_read_whatever_it_is_called(tmp_path, files, packed):
    result, sent = scanned(tmp_path, delivered({**files, **COPY}, packed))
    assert not mentions(sent, "corp-billing", "corp_billing", "Corp") and not mentions(sent, "corp.example")
    assert {(entry["package"], *entry["hosts"], entry["status"]) for entry in result["kept_back"]} == {("corp-billing", "pypi.corp.example", "own")}
    assert "lockfiles_not_read" not in incomplete(result) and not any("not read" in warning for warning in result["warnings"])


def delivered(files, packed):
    if packed == "zip":
        return {"shop.zip": make_zip(files)}
    if packed == "tar":
        return {"shop.tar": make_tar(files)}
    return {"shop.tar": make_image([{f"srv/shop/{name}": content for name, content in files.items()}])} if packed else files


def test_a_file_that_is_named_from_the_top_of_an_image_is_found_there(tmp_path):
    for number, stated in enumerate(("/etc/shop/base", "file:///etc/shop/base", "file:/etc/shop/base")):
        files = {"srv/requirements.txt": f"-r {stated}\n", "etc/shop/base": INDEX + "corp-billing==1.0\n"}
        for name, content in (("shop.tar", make_image([files])), ("shop.zip", make_zip(files))):
            result, sent = scanned(tmp_path / f"{number}{name}", {name: content})
            assert not mentions(sent, "corp-billing") and [entry["status"] for entry in result["kept_back"]] == ["own"]


@pytest.mark.parametrize("files", [
    {}, {"docs/base.txt": "corp-secret==1.0\n"},
    {"base.txt": "What this project asks of its readers is patience, and a pen.\n"}, {"base.txt": b"\0corp-secret==1.0\n"},
    {"base.txt": "MIT License\n\nCopyright (c) 2020\n"}])
def test_one_that_is_not_there_or_is_no_list_is_told_of_and_leaves_the_scan_incomplete(tmp_path, files):
    result, sent = scanned(tmp_path, {"requirements.txt": "-r base.txt\ndjango==3.2.0\n", **files})
    assert incomplete(result)["lockfiles_not_read"] == 1 and named(result) == {"django"} and not mentions(sent, "corp-secret")
    warning, = [one for one in result["warnings"] if "requirements files not read" in one]
    assert "app/requirements.txt takes in app/base.txt" in warning


def test_a_file_that_no_other_takes_in_is_no_list_of_the_projects(tmp_path):
    result, sent = scanned(tmp_path, {"requirements.txt": "django==3.2.0\n", "base.txt": "corp-secret==1.0\n", "pins": "corp-secret==1.0\n"})
    assert named(result) == {"django"} and not mentions(sent, "corp-secret") and "lockfiles_not_read" not in incomplete(result)


def test_the_packages_of_a_file_that_is_taken_in_are_looked_up_with_the_others(tmp_path):
    result, sent = scanned(tmp_path, {"requirements.txt": "-r base\n", "base": "django==3.2.0\nflask>=2\n"})
    component, = result["components"]
    assert component["name"] == "django" and component["locations"] == ["app/base"] and result["vulnerabilities"]
    assert [entry["file"] for entry in result["unpinned_requirements"]] == ["app/base"]


def test_what_only_limits_a_version_is_no_requirement(tmp_path):
    result, _ = scanned(tmp_path, {"requirements.txt": "-c limits\ndjango==3.2.0\n", "limits": "flask<3\nsix==1.16.0\n"})
    assert result["unpinned_requirements"] == [] and named(result) == {"django", "six"}
    # Unless another file takes it in as one.
    result, _ = scanned(tmp_path / "both", {"requirements.txt": "-c limits\n-r more\n", "more": "-r limits\n", "limits": "flask<3\nsix==1.16.0\n"})
    assert [entry["requirements"] for entry in result["unpinned_requirements"]] == [["flask<3"]]
    # What has the name of a list is one of the project's, whatever takes it in.
    result, _ = scanned(tmp_path / "named", {"requirements.txt": "-c requirements/limits.txt\ndjango==3.2.0\n", "requirements/limits.txt": "flask<3\n"})
    assert [entry["requirements"] for entry in result["unpinned_requirements"]] == [["flask<3"]]


def test_what_only_has_the_name_of_a_list_asks_for_nothing(tmp_path):
    result, sent = scanned(tmp_path, {"requirements.txt": "django==3.2.0\n", "requirements/apt-packages.txt": "libpq-dev\ncorp-tools\n"})
    assert named(result) == {"django"} and result["unpinned_requirements"] == [] and not mentions(sent, "corp-tools")


# ---- what a requirements file names is looked for in the inputs only, and within limits ----

def not_read(result):
    """What the scan says of the files that were taken in and not read."""
    assert incomplete(result)["lockfiles_not_read"]
    warning, = [one for one in result["warnings"] if "requirements files not read" in one]
    return warning


@pytest.mark.parametrize("stated", [
    "../outside.txt", "../../elsewhere/outside.txt", "sub/../../outside.txt", "..\\outside.txt", "{0}/outside.txt", "file://{0}/outside.txt",
    "{0}/app/../outside.txt"])
def test_what_is_outside_of_the_inputs_is_not_read_and_nothing_tells_whether_it_is_there(tmp_path, stated):
    told = []
    outside = [tmp_path / "outside.txt", tmp_path.parent / "elsewhere/outside.txt"]
    for is_there in (True, False):
        for path in outside:
            path.parent.mkdir(exist_ok=True)
            path.write_text("six==1.16.0\ncorp-secret==1.0\n", "utf-8") if is_there else path.unlink()
        result, sent = scanned(tmp_path, {"requirements.txt": f"-r {stated.format(tmp_path.as_posix())}\ndjango==3.2.0\n"})
        assert named(result) == {"django"} and not mentions(sent, "corp-secret", "six")
        told.append((not_read(result), result["warnings"], incomplete(result), sorted(result)))
    assert told[0] == told[1]


@pytest.mark.parametrize("pack", [make_zip, make_tar, lambda files: make_image([files])], ids=["zip", "tar", "image"])
@pytest.mark.parametrize("stated", ["../base.txt", "../../base.txt", "../../../base.txt", "/base.txt", "/../base.txt"])
def test_what_is_beside_an_archive_or_an_image_is_not_taken_in_from_there(tmp_path, pack, stated):
    packed = {"srv/requirements.txt": f"-r {stated}\ndjango==3.2.0\n"}
    for name, files in (("outer", {"shop.pack": pack(packed), "base.txt": "six==1.16.0\n"}),
                        ("inner", {"all.zip": make_zip({"in/shop.pack": pack(packed), "base.txt": "six==1.16.0\n", "in/base.txt": "six==1.16.0\n"})})):
        result, _ = scanned(tmp_path / name, files)
        assert named(result) == {"django"} and "base.txt" in not_read(result)


def test_an_image_has_the_files_that_its_last_layer_leaves(tmp_path):
    first = {"srv/requirements.txt": "-r base.txt\n-r more/pins\ndjango==3.2.0\n", "srv/base.txt": "six==1.16.0\n", "srv/more/pins": "idna==3.6\n"}
    for name, layer, there in (("kept", {"srv/other": ""}, {"six", "idna"}), ("deleted", {"srv/.wh.base.txt": ""}, {"idna"}),
                               ("emptied", {"srv/more/.wh..wh..opq": ""}, {"six"}), ("folder", {"srv/.wh.more": ""}, {"six"}),
                               ("changed", {"srv/base.txt": "urllib3==1.26.0\n"}, {"urllib3", "idna"})):
        result, _ = scanned(tmp_path / name, {"shop.tar": make_image([first, layer])})
        assert named(result) == {"django", *there}, name
        assert len(there) == 2 or "takes in app/shop.tar!/<example/app:1.0>/srv/" in not_read(result)


@pytest.fixture
def reads(monkeypatch):
    """The sizes of the files that were read because another takes them in."""
    sizes, judge = [], pypi.is_mostly_required
    monkeypatch.setattr(pypi, "is_mostly_required", lambda data: sizes.append(len(data)) or judge(data))
    return sizes


def test_each_file_is_read_once_however_often_and_in_whatever_circle_it_is_taken_in(tmp_path, reads):
    files = {"requirements.txt": "-r one\ndjango==3.2.0\n", "one": "-r two\n-r one\nsix==1.16.0\n", "two": "-r one\n-r requirements.txt\nidna==3.6\n",
             **{f"requirements/{number}.txt": "-r ../one\n-c ../two\n-r ./../one\n" for number in range(300)}}
    result, _ = scanned(tmp_path, files)
    assert named(result) == {"django", "six", "idna"} and "lockfiles_not_read" not in incomplete(result) and len(reads) == 2
    assert {item["name"]: item["locations"] for item in result["components"] if item["name"] != "django"} == {"six": ["app/one"], "idna": ["app/two"]}


@pytest.mark.parametrize("limits, there", [
    ({"LISTS_MAX_COUNT": 2}, {"a", "b"}), ({"LISTS_MAX_SIZE": 24}, {"a", "b"}), ({"LISTS_MAX_STEPS": 1}, {"a", "b", "c"}),
    ({"LISTS_MAX_COUNT": 4, "LISTS_MAX_SIZE": 66, "LISTS_MAX_STEPS": 2}, {"a", "b", "c", "d"})])
@pytest.mark.parametrize("packed", ["", "zip", "tar", "image"])
def test_beyond_the_limits_a_file_is_named_and_not_read(tmp_path, monkeypatch, packed, limits, there):
    for name, limit in limits.items():
        monkeypatch.setattr(sys.modules[scan.__module__], name, limit)
    files = {"requirements.txt": "-r a\n-r b\n-r c\ndjango==3.2.0\n", "a": "six==1.16.0\n", "b": "idna==3.6.0\n", "c": "-r d\n# 34567890\nflask==3.0.0\n", "d": "urllib3==2.0\n"}
    packages = {"a": "six", "b": "idna", "c": "flask", "d": "urllib3"}
    result, _ = scanned(tmp_path, delivered(files, packed))
    assert named(result) == {"django", *(packages[name] for name in there)}
    assert len(there) == 4 or f"/{min({'a', 'b', 'c', 'd'} - there)}" in not_read(result)


@pytest.mark.parametrize("packed", ["", "zip", "tar", "image"])
def test_one_that_is_larger_than_a_list_is_not_read(tmp_path, monkeypatch, packed):
    for limit, there in ((13, {"django", "six"}), (12, {"django"})):
        monkeypatch.setattr(archive, "LIST_MAX_SIZE", limit)
        result, _ = scanned(tmp_path / str(limit), delivered({"requirements.txt": "-r base\ndjango==3.2.0\n", "base": "six == 1.16.0"}, packed))
        assert named(result) == there and (len(there) == 2 or "/base" in not_read(result))


def test_an_archive_is_opened_for_them_within_the_limits_it_was_first_opened_in(tmp_path, monkeypatch, reads):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as packed:
        packed.writestr("requirements.txt", "-r bomb\n-r whole.zip!/deep\ndjango==3.2.0\n")
        packed.writestr("bomb", b"six==1.16.0\n" + b"#" * (12 << 20))
    monkeypatch.setattr(archive, "SPOOL_SIZE", 1 << 20)
    result, _ = scanned(tmp_path, {"shop.zip": buffer.getvalue()})
    assert named(result) == {"django"} and "takes in app/shop.zip!/bomb" in not_read(result) and not reads
    # One archive in the other, as deep as they are opened.
    path, found = tmp_path / "a.zip", []
    data, at = make_zip({"base": b"six==1.16.0\n"}), "a.zip!/base"
    for _ in range(archive.Walker().max_depth + 2):
        path.write_bytes(data)
        found.append([item.location for item in archive.Walker(lists=[at]).walk(path)] == [at])
        data, at = make_zip({"a.zip": data}), f"a.zip!/{at}"
    assert found == [True] * archive.Walker().max_depth + [False] * 2


def later(monkeypatch, change):
    """Something happens to the inputs when they were gone through, and before the files that were named are looked for."""
    files = sys.modules[scan.__module__]._PythonFiles
    settle = files.settle
    monkeypatch.setattr(files, "settle", lambda self, *stated: change() or settle(self, *stated))


@pytest.mark.parametrize("packed", ["", "zip", "tar", "image"])
@pytest.mark.parametrize("change", ["gone", "folder", "garbage", "cut short", "empty", "all gone"])
def test_one_that_is_gone_or_changed_by_then_was_not_read_and_the_scan_goes_on(tmp_path, monkeypatch, packed, change):
    at = tmp_path / "app" / (f"shop.{'zip' if packed == 'zip' else 'tar'}" if packed else "base")

    def happens():
        data = at.read_bytes()
        at.unlink()
        if change == "folder":
            at.mkdir()
        elif change != "gone" and change != "all gone":
            at.write_bytes({"garbage": b"\0\xff" * 4000, "cut short": data[:len(data) // 2] if packed else b"", "empty": b""}[change])
        if change == "all gone":
            for path in at.parent.iterdir():
                path.unlink()
    later(monkeypatch, happens)
    result, _ = scanned(tmp_path, delivered({"requirements.txt": "-r base\ndjango==3.2.0\n", "a": "#" * 9000, "base": "six==1.16.0\n"}, packed))
    assert named(result) == {"django"}
    if packed or change not in ("cut short", "empty"):      # an empty list is one
        assert "/base" in not_read(result)


@pytest.mark.parametrize("option", ["--index-url", "-i", "--extra-index-url", "--extra-index-url="])
def test_the_index_that_a_file_names_is_believed_though_the_most_of_it_is_no_list(tmp_path, option):
    notes = f"How we install this\n\nFirst ask for access.\nThen use what follows.\n{option.rstrip('=')}{'=' if '=' in option else ' '}https://pypi.corp.example/simple\nsix==1.16.0\n"
    result, sent = scanned(tmp_path, {"requirements.txt": "-r notes.md\ncorp-billing==1.0\n", "notes.md": notes})
    assert not mentions(sent, "corp-billing", "corp.example") and [entry["package"] for entry in result["kept_back"]] == ["corp-billing"]
    assert "six" not in named(result) and "takes in app/notes.md" in not_read(result)


def test_while_a_file_that_was_not_read_says_nothing_of_where_a_package_is_from(tmp_path):
    files = {"requirements.txt": "-r ../base.txt\ncorp-billing==1.0\n"}
    result, sent = scanned(tmp_path, files)
    assert not_read(result) and mentions(sent, "corp-billing") and not result["kept_back"]
    # Where another one of the project's files does, or whoever scans it.
    result, sent = scanned(tmp_path / "stated", {**files, "requirements.txt": INDEX + files["requirements.txt"]})
    assert not_read(result) and not mentions(sent, "corp-billing")
    result, sent = scanned(tmp_path / "said", files, first_party_pypi=("corp-",))
    assert not_read(result) and not mentions(sent, "corp-billing")


PACKS = {"folder": None, "zip": zip_of_links, "tar": tar_of_links, "image.tar": image_of_links, "asar": asar_of_links}


@pytest.mark.parametrize("pack", PACKS)
@pytest.mark.parametrize("links, stated", [
    ({"base.txt": "shared/pins"}, "base.txt"), ({"base": "shared"}, "base/pins"), ({"base": "shared", "shared/more": "pins"}, "base/more"),
    ({"way": "base", "base": "shared"}, "way/pins"), ({"way": "sub/on", "sub/on": "../shared"}, "way/pins")])
def test_a_file_is_found_by_way_of_links(tmp_path, pack, links, stated):
    files = {"requirements.txt": f"-r {stated}\n", "shared/pins": INDEX + "corp-billing==1.0\n", "sub/x": "x", **COPY}
    if pack == "folder":
        folder_of_links({name: content.encode() for name, content in files.items()}, links, tmp_path / "app")
        files = {}
    else:
        files = {f"shop.{pack.rpartition('.')[2]}": PACKS[pack]({name: content.encode() for name, content in files.items()}, links)}
    result, sent = scanned(tmp_path, files)
    assert "lockfiles_not_read" not in incomplete(result) and not mentions(sent, "corp-billing")
    assert [entry["status"] for entry in result["kept_back"]] == ["own"]


def test_two_names_of_one_folder_have_the_file_each(tmp_path):
    folder_of_links({"shared/pins": b"six==1.16.0\n"}, {"one": "shared", "two": "shared"}, tmp_path / "app")
    result, _ = scanned(tmp_path, {"a/requirements.txt": "-r ../one/pins\n", "b/requirements.txt": "-r ../two/pins\n"})
    assert "lockfiles_not_read" not in incomplete(result)
    assert [item["locations"] for item in result["components"]] == [["app/one/pins", "app/two/pins"]]


def test_a_link_out_of_a_folder_is_followed_as_for_every_other_file(tmp_path):
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared/pins").write_bytes(b"six==1.16.0\n")
    folder_of_links({"requirements.txt": b"-r base/pins\n"}, {"base": "../shared"}, tmp_path / "app")
    result, _ = scanned(tmp_path, {})
    assert named(result) == {"six"} and "lockfiles_not_read" not in incomplete(result)


@pytest.mark.parametrize("links", [{"base": "../outside"}, {"one": "..", "base": "one/outside"}, {"base": "/etc", "pins": "base/hostname"}, {"loop": "loop/loop"}])
def test_no_link_leads_out_of_what_an_archive_unpacked(tmp_path, links):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/pins").write_bytes(b"six==1.16.0\n")
    folder_of_links({"requirements.txt": b"-r base/pins\n"}, links, tmp_path / "unpacked")
    places = [f"a.7z!/{name}" for name in ("base/pins", "one/outside/pins", "pins", "loop/pins", "../outside/pins")]
    assert not [*archive.Walker(lists=places)._directory(tmp_path / "unpacked", "a.7z!/", 1, follow_links=False)]
    # What it holds itself is found by way of them.
    (tmp_path / "unpacked/real").mkdir()
    (tmp_path / "unpacked/real/pins").write_bytes(b"six==1.16.0\n")
    folder_of_links({}, {"way": "real"}, tmp_path / "unpacked")
    found = archive.Walker(lists=[*places, "a.7z!/way/pins"])._directory(tmp_path / "unpacked", "a.7z!/", 1, follow_links=False)
    assert [(item.kind, item.location) for item in found] == [("python-list", "a.7z!/way/pins")]


@pytest.mark.parametrize("outside", ["outside", "unpacked-too"])
def test_no_link_that_was_passed_over_leads_out_of_it_either(tmp_path, outside):
    """What is not on the way is not looked into, so nobody knows of the link in there."""
    (tmp_path / outside).mkdir()
    (tmp_path / outside / "pins").write_bytes(b"six==1.16.0\n")
    folder_of_links({"requirements.txt": b"-r base/pins\n", "aside/real/pins": b"idna==3.6\n"},
                    {"base": "aside/way", "aside/way": f"../../{outside}", "inside": "aside/other", "aside/other": "real"}, tmp_path / "unpacked")
    assert (tmp_path / "unpacked/base/pins").read_bytes() == b"six==1.16.0\n"
    found = archive.Walker(lists=["a.7z!/base/pins", "a.7z!/inside/pins"])._directory(tmp_path / "unpacked", "a.7z!/", 1, follow_links=False)
    assert [(item.location, item.read()) for item in found] == [("a.7z!/inside/pins", b"idna==3.6\n")]


@pytest.mark.parametrize("packed", ["", "zip", "tar", "image"])
def test_one_that_is_excluded_is_not_read_because_another_takes_it_in(tmp_path, packed):
    files = {"requirements.txt": "-r base\n-r left/pins\ndjango==3.2.0\n", "base": "six==1.16.0\n", "left/pins": "idna==3.6\n"}
    result, _ = scanned(tmp_path, delivered(files, packed), exclude=("*/left/*",))
    assert named(result) == {"django", "six"} and "/left/pins" in not_read(result)


def test_one_is_beside_an_archive_though_its_name_begins_like_that_of_the_archive(tmp_path):
    files = {"shop.zip": make_zip({"requirements.txt": "-r ../shop.zip!pins\ndjango==3.2.0\n"}), "shop.zip!pins": "six==1.16.0\n"}
    result, _ = scanned(tmp_path, files)
    assert named(result) == {"django"} and "shop.zip!pins" in not_read(result)


def test_an_input_that_cannot_be_opened_once_more_has_none_of_them(tmp_path, monkeypatch):
    walk = archive.Walker.walk

    def refused(self, path, label=None):
        if self.lists is not None:
            raise PermissionError(13, "Permission denied")
        return walk(self, path, label)
    monkeypatch.setattr(archive.Walker, "walk", refused)
    result, _ = scanned(tmp_path, {"requirements.txt": "-r base\ndjango==3.2.0\n", "base": "six==1.16.0\n"})
    assert named(result) == {"django"} and "/base" in not_read(result)


def test_only_what_is_on_the_way_to_them_is_gone_through_again(tmp_path, monkeypatch):
    walked, asked, entered = [], [], []
    walk, kind, refuses = archive.Walker.walk, archive.Walker._kind, archive._refuses_entry
    monkeypatch.setattr(archive.Walker, "walk", lambda self, path, label=None: walked.append((self.lists, label, self.unpacker)) or walk(self, path, label))
    monkeypatch.setattr(archive.Walker, "_kind", lambda self, name, *more: (asked.append(name) if self.lists else None) or kind(self, name, *more))
    monkeypatch.setattr(archive, "_refuses_entry", lambda here, names: entered.append(here.name) or refuses(here, names))
    folder_of_links({"requirements.txt": b"-r in/pins\n-r shop.zip!/deep/pins\n-r gone\ndjango==3.2.0\n", "in/pins": b"six==1.16.0\n", "in/other.txt": b"a", "aside/one/two": b"a",
                     "shop.zip": make_zip({"deep/pins": "idna==3.6\n", "deep/other.zip": make_zip({"a": "a"}), "more.txt": "a"}), "last.zip": make_zip({"a": "a"})}, {}, tmp_path / "app")
    (tmp_path / "beside").mkdir()
    (tmp_path / "beside/pins").write_text("flask==1.0\n", "utf-8")
    net = Net(tmp_path / "cache", transport=ScriptedTransport(osv()), sleep=lambda s: None)
    result = scan([tmp_path / "app", tmp_path / "beside"], net, Options(unpacker="unrar"), log=lambda m: None)
    assert named(result) == {"django", "six", "idna"} and "takes in app/gone" in not_read(result)
    wanted = ["app/gone", "app/in/pins", "app/shop.zip!/deep/pins"]
    assert walked == [(None, "app", "unrar"), (None, "beside", "unrar"), (wanted, "app", "unrar")]
    assert sorted(asked) == ["deep/pins", "in/pins", "shop.zip"] and sorted(entered) == ["app", "app", "aside", "beside", "in", "in", "one"]


def test_what_an_image_has_in_the_end_is_found_out_once(tmp_path, monkeypatch):
    unpacked, unpack = [], archive.Walker._in_the_end
    monkeypatch.setattr(archive.Walker, "_in_the_end", lambda self, layer, layers, at: unpacked.append(at) or unpack(self, layer, layers, at))
    lower = {"srv/requirements.txt": "-r base\n-r gone\n-r kept\ndjango==3.2.0\n", "srv/base": "flask==1.0\n", "srv/gone": "flask==1.0\n", "srv/kept": "idna==3.6\n"}
    image = make_image([lower, {"srv/base": "six==1.16.0\n", "srv/.wh.gone": ""}], "shop:1")
    result, _ = scanned(tmp_path, {"shop.tar": image})
    assert named(result) == {"django", "six", "idna"} and "takes in app/shop.tar!/<shop:1>/srv/gone" in not_read(result)
    assert unpacked == ["app/shop.tar!/<shop:1>"]


@pytest.mark.parametrize("name, kept", [("requirements.txt", True), ("requirements.in", True), ("package-lock.json", False)])
def test_what_an_image_has_is_kept_only_if_there_is_a_list_in_it(tmp_path, name, kept):
    (tmp_path / "shop.tar").write_bytes(make_image([{f"srv/{name}": "{}", "srv/lib/a.js": "a"}], "shop:1"))
    walker = archive.Walker()
    list(walker.walk(tmp_path / "shop.tar"))
    assert list(walker.images) == [("shop.tar!/<shop:1>", "layer0/layer.tar")] * kept


@pytest.mark.parametrize("change", [None, b"", b"\0\xff" * 4000, b"\x1f\x8b\x08\0" + b"\xff" * 4000, b"BZh9" + b"\xff" * 4000, b"\xfd7zXZ\0" + b"\xff" * 4000, b"\x28\xb5\x2f\xfd" + b"\0" * 99])
def test_a_layer_that_is_gone_or_changed_by_then_was_not_read_and_the_scan_goes_on(tmp_path, monkeypatch, change):
    layer = tmp_path / "app/image/layer0/layer.tar"

    def happens():
        layer.unlink()
        if change is not None:
            layer.write_bytes(change)
    later(monkeypatch, happens)
    image = make_image([{"srv/requirements.txt": "-r base\ndjango==3.2.0\n", "srv/base": "six==1.16.0\n"}], "shop:1")
    with tarfile.open(fileobj=io.BytesIO(image)) as packed:
        result, _ = scanned(tmp_path, {f"image/{member.name}": packed.extractfile(member).read() for member in packed})
    assert named(result) == {"django"} and "takes in app/image/<shop:1>/srv/base" in not_read(result)


def test_nothing_is_gone_through_again_where_all_was_read(tmp_path, monkeypatch):
    walked, walk = [], archive.Walker.walk
    monkeypatch.setattr(archive.Walker, "walk", lambda self, path, label=None: walked.append(self.lists) or walk(self, path, label))
    scanned(tmp_path / "one", {"requirements.txt": "-r requirements/base.txt\ndjango==3.2.0\n", "requirements/base.txt": "six==1.16.0\n"})
    assert walked == [None]
    scanned(tmp_path / "two", {"requirements.txt": "-r base\n-r https://pypi.corp.example/all.txt\n", "base": "-r base.txt\n", "base.txt": "six==1.16.0\n"})
    assert walked == [None, None, ["app/base"], ["app/base.txt"]]


@pytest.mark.parametrize("text, is_list", [
    ("", True), ("# nothing but this\n", True), ("six\n", True), ("six==1.16.0\n", True), ("-r other\n", True), ("./vendor/a.whl\n", True),
    ("corp-billing \\\n    ==1.0\n", True), ("corp-billing==1.0 \\\n --hash=sha256:a \\\n --hash=sha256:b\n", True), ("--index-url \\\n https://pypi.corp.example/simple\n", True),
    # Half of the lines will do: pip refuses the others, and whoever wrote them meant a list.
    ("six==1.16.0\nthis is no requirement\n", True), ("six==1.16.0\nthis is no requirement\nand neither is this\n", False),
    ("MIT License\n\nCopyright (c) 2020\n", False), ("six==1.16.0\n\0\n", False)])
def test_what_is_a_list_of_requirements(text, is_list):
    assert pypi.is_mostly_required(text.encode()) is is_list
    assert "\0" in text or pypi.is_mostly_required(text.encode("utf-16")) is is_list


def test_lines_are_joined_up_to_a_length(monkeypatch):
    assert pypi.joined_lines("a \\\n b \\\n  c\nd \\") == ["a   b    c", "d "]
    assert pypi.joined_lines("# a \\\nb") == ["# a \\", "b"]
    monkeypatch.setattr(pypi, "LINE_MAX_LENGTH", 20)
    assert pypi.joined_lines("a==1 \\\n--hash=a \\\n--hash=b \\\n--hash=c\nb==2") == ["a==1  --hash=a ", "--hash=b  --hash=c", "b==2"]
    found = pypi.parse("base.txt", b"a==1 \\\n--hash=a \\\n--hash=b \\\n--hash=c\nb==2\n")
    assert [(package.name, package.version) for package in found.packages] == [("a", "1"), ("b", "2")] and not found.problem
    # One that is longer by itself is not taken apart, which is told.
    found = pypi.parse("base.txt", b"b==2\n" + b"x" * 21 + b"\n" + b"c==3                      # why\n")
    assert [package.name for package in found.packages] == ["b", "c"] and found.problem == "has a line of more than 20 characters"
    # What was wrong with the file before is not forgotten for it.
    monkeypatch.setattr(pypi, "problem_of", lambda text: "is cut short")
    assert pypi.parse("base.txt", b"x" * 21).problem == "is cut short"


@pytest.mark.parametrize("line", ["a[" * 32000, "-" * 64000, "a/b" + " " * 64000 + "[", "a/" + " [" * 31000, "a \\\n" * 21000, "--index-url " * 5000, "a==1;" + "'" * 64000, "(" * 64000])
def test_a_long_line_takes_no_longer_than_its_length_says(line):
    """Where one more length of it takes twice as long, or four times."""
    def seconds(text):
        begun = time.perf_counter()
        pypi.is_mostly_required(text)
        pypi.parse("base.txt", text)
        return time.perf_counter() - begun
    assert min(seconds(line.encode()) for _ in range(3)) < 1


def test_an_input_is_told_of_that_holds_nothing_but_a_list_that_none_takes_in(tmp_path):
    for name, content in {"app/requirements.txt": "-r ../base/pins\n", "base/pins": "django==3.2.0\n", "notes/pins": "six==1.16.0\n"}.items():
        (tmp_path / name).parent.mkdir()
        (tmp_path / name).write_text(content, "utf-8")

    def told(*inputs):
        result = scan([tmp_path / name for name in inputs], Net(tmp_path / "cache", transport=ScriptedTransport(osv()), sleep=lambda s: None),
                      Options(), log=lambda m: None)
        return named(result), [warning.partition(":")[0] for warning in result["warnings"] if warning.startswith("nothing to identify")]
    assert told("app", "base") == ({"django"}, [])
    assert told("app", "base", "notes") == ({"django"}, ["nothing to identify in one of the inputs (notes)"])


def test_a_list_that_a_link_leads_to_is_found_by_the_name_of_the_link(tmp_path):
    link = tarfile.TarInfo("base.txt")
    link.type, link.linkname = tarfile.SYMTYPE, "shared/pins-3.12"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in {"requirements.txt": "-r base.txt\n", "shared/pins-3.12": INDEX + "corp-billing==1.0\n", **COPY}.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content.encode()))
        archive.addfile(link)
    result, sent = scanned(tmp_path, {"shop.tar": buffer.getvalue()})
    assert not mentions(sent, "corp-billing") and [entry["status"] for entry in result["kept_back"]] == ["own"]


@pytest.mark.parametrize("key", ["file", "path"])
def test_the_address_of_a_single_file_in_a_pipfile_lock_tells_where_it_is_from(tmp_path, key):
    entries = {"corp-billing": {key: "https://pypi.corp.example/files/corp_billing-1.0-py3-none-any.whl", "version": "==1.0"},
               "django": {"version": "==3.2.0", "index": "pypi"}}
    result, sent = scanned(tmp_path, {"Pipfile.lock": json.dumps(
        {"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": entries})})
    assert not mentions(sent, "corp-billing") and mentions(sent, "django")
    assert [(entry["package"], entry["hosts"], entry["status"]) for entry in result["kept_back"]] == [("corp-billing", ["pypi.corp.example"], "own")]


# A host that has public packages too may only pass them on, as a mirror does.
@pytest.mark.parametrize("stated, status", [({"index": "corp"}, "own"), ({}, "not-checked")])
def test_the_sources_of_a_pipfile_lock_tell_where_a_package_is_from(tmp_path, stated, status):
    sources = [{"name": "corp", "url": "https://pypi.corp.example/simple"}, *([{"name": "pypi", "url": "https://pypi.org/simple"}] if stated else [])]
    result, sent = scanned(tmp_path, {"Pipfile.lock": json.dumps(
        {"_meta": {"sources": sources}, "default": {"corp-billing": {"version": "==1.0", **stated}, "django": {"version": "==3.2.0"}}})})
    assert not mentions(sent, "corp-billing") and mentions(sent, "django")
    assert [(entry["package"], entry["hosts"], entry["status"]) for entry in result["kept_back"]] == [("corp-billing", ["pypi.corp.example"], status)]


# ---- archives and repositories on the machine itself ----

WHEEL, SDIST, TGZ = "vendor/{under}-1.0-py3-none-any.whl", "vendor/{name}-1.0.tar.gz", "vendor/{name}-1.0.0.tgz"
PIPFILE = '{{"_meta": {{"sources": [{{"name": "pypi", "url": "https://pypi.org/simple"}}]}}, "default": {{"{name}": {{%s}}}}}}'
PNPM = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '{name}':
        specifier: file:vendor/{name}-1.0.0.tgz
        version: file:vendor/{name}-1.0.0.tgz

packages:

  '{name}@file:vendor/{name}-1.0.0.tgz':
    resolution: {{integrity: sha512-a, tarball: file:vendor/{name}-1.0.0.tgz}}
    version: 1.0.0

snapshots:

  '{name}@file:vendor/{name}-1.0.0.tgz': {{}}
"""
BERRY = """__metadata:
  version: 8
  cacheKey: 10

"{name}@file:./vendor/{name}-1.0.0.tgz::locator=shop%40workspace%3A.":
  version: 1.0.0
  resolution: "{name}@file:./vendor/{name}-1.0.0.tgz#./vendor/{name}-1.0.0.tgz::hash=0a1b2c&locator=shop%40workspace%3A."
  checksum: 10/abc
  languageName: node
  linkType: hard
"""
PATCHED = """
"{name}@patch:{name}@file%3A./vendor/{name}-1.0.0.tgz#./{name}.patch::locator=shop%40workspace%3A.":
  version: 1.0.0
  resolution: "{name}@patch:{name}@file%3A./vendor/{name}-1.0.0.tgz%23./vendor/{name}-1.0.0.tgz#./{name}.patch::version=1.0.0&hash=0a&locator=shop%40workspace%3A."
  checksum: 10/abc
  languageName: node
  linkType: hard
"""
NPM_3 = '{{"name": "shop", "lockfileVersion": 3, "packages": {{"": {{"name": "shop"}}, "node_modules/{name}": {{"version": "1.0.0", "resolved": "%s"}}}}}}'
LOCAL_ARCHIVES = [
    ("poetry.lock", '[[package]]\nname = "{name}"\nversion = "1.0"\nfiles = [{{file = "%s", hash = "sha256:a"}}]\n\n[package.source]\ntype = "file"\nurl = "%s"\n\n'
                    '[metadata]\nlock-version = "2.0"\n' % (WHEEL.partition("/")[2], WHEEL)),
    ("uv.lock", 'version = 1\n\n[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {{ path = "%s" }}\nwheels = [{{ filename = "%s", hash = "sha256:a" }}]\n'
                % (WHEEL, WHEEL.partition("/")[2])),
    ("uv.lock", 'version = 1\n\n[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {{ path = "%s" }}\nsdist = {{ hash = "sha256:a" }}\n' % SDIST),
    ("pdm.lock", '[metadata]\nlock_version = "4.5.0"\n\n[[package]]\nname = "{name}"\nversion = "1.0"\npath = "./%s"\nfiles = [{{file = "%s", hash = "sha256:a"}}]\n'
                 % (WHEEL, WHEEL.partition("/")[2])),
    ("pylock.toml", 'lock-version = "1.0"\n\n[[packages]]\nname = "{name}"\nversion = "1.0"\narchive = {{ path = "%s", hashes = {{ sha256 = "a" }} }}\n' % WHEEL),
    ("pylock.toml", 'lock-version = "1.0"\n\n[[packages]]\nname = "{name}"\narchive = {{ path = "%s", hashes = {{ sha256 = "a" }} }}\n' % SDIST),
    ("pylock.toml", 'lock-version = "1.0"\n\n[[packages]]\nname = "{name}"\nversion = "1.0"\nwheels = [{{ path = "%s", hashes = {{ sha256 = "a" }} }}]\n' % WHEEL),
    ("pylock.toml", 'lock-version = "1.0"\n\n[[packages]]\nname = "{name}"\nversion = "1.0"\nsdist = {{ path = "%s", hashes = {{ sha256 = "a" }} }}\n' % SDIST),
    ("Pipfile.lock", PIPFILE % f'"file": "./{WHEEL}"'), ("Pipfile.lock", PIPFILE % f'"file": "file:///srv/{WHEEL}", "version": "==1.0"'),
    ("Pipfile.lock", PIPFILE % f'"path": "./{SDIST}"'), ("Pipfile.lock", PIPFILE % '"git": "file:///srv/{name}.git", "ref": "0123"'),
    *(("requirements.txt", options + asked + "\n") for options in ("", "--index-url https://pypi.org/simple\n", "--extra-index-url https://pypi.corp.example/simple\n")
      for asked in (f"./{WHEEL}", f"{{name}} @ file:///srv/{WHEEL}")),
    *(("requirements.txt", asked + "\n") for asked in (
        f"./{WHEEL}[extra]", f"file:./{SDIST}", f"{{name}}[extra]@file:{SDIST} ; python_version > '3.8'", "./vendor/{name}.tar.gz", "vendor\\{under}-1.0-py3-none-any.whl",
        "git+file:///srv/{name}.git@v1#egg={name}", "{name} @ git+file:///srv/{name}.git")),
    ("package-lock.json", NPM_3 % f"file:{TGZ}"), ("package-lock.json", NPM_3 % "git+file:///srv/{name}.git#0123"),
    ("package-lock.json", '{{"name": "shop", "lockfileVersion": 1, "dependencies": {{"{name}": {{"version": "file:%s", "integrity": "sha512-a"}}}}}}' % TGZ),
    ("yarn.lock", '# yarn lockfile v1\n\n\n"{name}@file:./%s":\n  version "1.0.0"\n  resolved "file:./%s#0a1b"\n' % (TGZ, TGZ)),
    ("yarn.lock", '# yarn lockfile v1\n\n\n"{name}@file:./%s":\n  version "1.0.0"\n' % TGZ),
    ("yarn.lock", '# yarn lockfile v1\n\n\n"{name}@./%s":\n  version "1.0.0"\n  resolved "./%s#0a1b"\n' % (TGZ, TGZ)),
    ("yarn.lock", BERRY), ("yarn.lock", BERRY + PATCHED),
    ("pnpm-lock.yaml", PNPM),
    ("pnpm-lock.yaml", "lockfileVersion: 5.4\n\nspecifiers:\n  {name}: file:%s\n\ndependencies:\n  {name}: file:%s\n\npackages:\n\n  file:%s:\n"
                       "    resolution: {{integrity: sha512-a, tarball: file:%s}}\n    name: {name}\n    version: 1.0.0\n    dev: false\n" % ((TGZ,) * 4))]


def beside(lockfile, text, name):
    """The project with a package that lies beside it, and with the installed copy of that."""
    under = name.replace("-", "_")
    copy = {f"venv/lib/python3.12/site-packages/{under}-1.0.dist-info/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n\n",
            f"venv/lib/python3.12/site-packages/{under}-1.0.dist-info/direct_url.json": json.dumps({"url": f"file:///srv/vendor/{under}.whl", "archive_info": {}})} \
        if lockfile not in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") else {
        f"node_modules/{name}/package.json": json.dumps({"name": name, "version": "1.0.0", "_resolved": f"file:vendor/{name}-1.0.0.tgz"})}
    return {lockfile: text.format(name=name, under=under), **copy}


@pytest.mark.parametrize("lockfile, text", LOCAL_ARCHIVES)
def test_a_package_that_lies_beside_the_project_is_sent_only_if_its_name_is_known_as_public(tmp_path, lockfile, text):
    result, sent = scanned(tmp_path / "own", beside(lockfile, text, "corp-billing"))
    assert not mentions(sent, "corp-billing", "corp_billing") and named(result) == {"corp-billing"}
    assert {(entry["package"], entry["status"]) for entry in result["kept_back"]} == {("corp-billing", "not-checked")}
    assert incomplete(result)["names_not_sent"] == 1 and "from files beside the project" in render_summary(result)
    assert "package from a file or a folder beside the project not looked up" in render_summary(result)
    prefix = "first_party_npm" if "npm" in {entry["ecosystem"] for entry in result["kept_back"]} else "first_party_pypi"
    result, sent = scanned(tmp_path / "own", {}, **{prefix: ("corp-",)})
    assert not mentions(sent, "corp-billing", "corp_billing") and not named(result) and "names_not_sent" not in incomplete(result)
    public = "django" if prefix == "first_party_pypi" else "lodash"
    result, sent = scanned(tmp_path / "public", beside(lockfile, text, public))
    assert mentions(sent, f'"{public}"') and result["kept_back"] == [] and result["vulnerabilities"]


def test_an_index_that_is_a_folder_and_a_copy_that_was_installed_from_a_file_do_not_make_a_package_the_deliverers(tmp_path):
    """Whoever installs without a network has the public packages in such a folder. docs/network.md says what to do about one's own."""
    lock = 'version = 1\n\n[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {{ registry = "./wheels" }}\nwheels = [{{ path = "{under}-1.0-py3-none-any.whl" }}]\n'
    for number, files in enumerate((beside("uv.lock", lock, "corp-billing"), beside("requirements.txt", "--no-index\n--find-links ./wheels\n{name}==1.0\n", "corp-billing"),
                                    beside("other.txt", "", "corp-billing"))):
        result, sent = scanned(tmp_path / str(number), files)
        assert mentions(sent, "corp-billing") and result["kept_back"] == [], number


@pytest.mark.parametrize("more, wheel", [
    ('index = "https://pypi.org/simple"\n', ""), ("", ', url = "https://files.pythonhosted.org/packages/aa/bb/corp_billing-1.0-py3-none-any.whl"')])
def test_a_copy_beside_the_lock_file_of_what_an_index_has_is_the_indexs(tmp_path, more, wheel):
    lock = ('lock-version = "1.0"\n\n[[packages]]\nname = "corp-billing"\nversion = "1.0"\n' + more +
            'wheels = [{ path = "vendor/corp_billing-1.0-py3-none-any.whl"' + wheel + ', hashes = { sha256 = "a" } }]\n')
    result, sent = scanned(tmp_path, {"pylock.toml": lock})
    assert mentions(sent, "corp-billing") and result["kept_back"] == []


def test_what_conda_built_is_no_file_beside_the_project(tmp_path):
    asked = "corp-billing @ file:///home/conda/feedstock_root/build_artifacts/billing_1700000000000/work/dist/corp_billing-1.0-py3-none-any.whl\n"
    result, sent = scanned(tmp_path, {"requirements.txt": asked})
    assert mentions(sent, "corp-billing") and result["kept_back"] == []


def test_a_folder_of_the_project_makes_the_archive_of_it_the_deliverers_own_too():
    folder, archive = Sighting("npm", "corp-billing", "", (), "a", "folder"), Sighting("npm", "corp-billing", "1.0.0", (), "b", "archive")
    assert KeptBack([archive], told=[folder]).own and KeptBack([archive]).names and not KeptBack([archive]).own
    assert not KeptBack([archive, Sighting("npm", "corp-billing", "1.0.0", (PUBLIC,), "c")]).names


@pytest.mark.parametrize("ecosystem, name, stated, is_public", [
    ("npm", "corp-billing", ("Corp-Billing",), True), ("npm", "Corp-Billing", ("corp-billing",), True), ("npm", "corp-billing", ("corp-",), False), ("npm", "corp-billing-api", ("corp-billing",), False),
    ("npm", "@corp/billing", ("@corp/",), True), ("npm", "@corp/billing", ("@corp/billing",), True), ("npm", "@corp-two/billing", ("@corp/", "@corp"), False),
    ("npm", "corp-billing", ("/", ""), False), ("pypi", "corp-billing", ("Corp_Billing",), True), ("pypi", "corp-billing", ("corp-", ""), False)])
def test_a_package_that_is_said_to_be_public_is_looked_up_and_none_beside_it(ecosystem, name, stated, is_public):
    named = registries.Named(**{ecosystem: stated})
    kept = KeptBack([Sighting(ecosystem, name, "1.0.0", (), "a", "archive"), Sighting(ecosystem, name, "1.0.0", (CORP,), "b")], named=named)
    assert (not kept.names) is is_public


def test_the_options_that_say_of_a_package_that_it_is_public_have_it_looked_up(tmp_path, capsys):
    from binwitness import cli
    wheels = "./corp_billing-1.0-py3-none-any.whl\n./corp_secret-1.0-py3-none-any.whl\n"
    files = {"requirements.txt": wheels, "package-lock.json": lock([("corp-pay", "1.0.0"), ("corp-key", "1.0.0"), ("lodash", "4.17.20")], CORP)}
    result, sent = scanned(tmp_path, files, public_pypi=("Corp_Billing",), public_npm=("corp-pay",))
    assert mentions(sent, "corp-billing") and mentions(sent, "corp-pay") and not mentions(sent, "corp-secret", "corp-key")
    assert {entry["package"] for entry in result["kept_back"]} == {"corp-secret", "corp-key"} and incomplete(result)["names_not_sent"] == 2
    assert "--public-npm or --public-pypi NAME" in render_summary(result)
    assert cli.main(["scan", str(tmp_path / "app"), "-o", str(tmp_path / "out"), "--lookup", "local", "--db-dir", str(tmp_path / "none"),
                     "--public-pypi", "Corp_Billing", "--public-npm", "corp-pay"]) == 0
    options = json.loads((tmp_path / "out/binwitness.json").read_text("utf-8"))["options"]
    assert options["public_pypi"] == ["Corp_Billing"] and options["public_npm"] == ["corp-pay"]


def test_one_that_is_said_to_be_the_deliverers_own_stays_here_whatever_else_is_said_of_it(tmp_path):
    result, sent = scanned(tmp_path, {"requirements.txt": "./corp_billing-1.0-py3-none-any.whl\n"}, public_pypi=("corp-billing",), first_party_pypi=("corp-",))
    assert not mentions(sent, "corp-billing") and not named(result)


# ---- datasets that are installed here ----

@pytest.fixture
def local_npm(tmp_path):
    malicious = {"id": "MAL-2026-1", "modified": "2026-01-01T00:00:00Z", "summary": "Malicious code in corp-billing",
                 "affected": [{"package": {"ecosystem": "npm", "name": "corp-billing"}, "versions": ["1.0.0"]}]}
    archive = make_zip({f"{record['id']}.json": json.dumps(record) for record in (malicious, ADVISORIES[0])})
    LocalDb(tmp_path / "db").sync(["osv-npm"], log=lambda m: None, fetcher=fetcher(ScriptedTransport({"npm/all.zip": archive})))
    return LocalDb(tmp_path / "db")


@pytest.mark.parametrize("others", [[], [("lodash", "4.17.20", CORP)]], ids=["own", "mirror"])
def test_a_malicious_package_from_a_host_of_the_deliverers_is_found_here_and_not_sent(tmp_path, local_npm, others):
    result, sent = scanned(tmp_path, {"package-lock.json": lock([("corp-billing", "1.0.0", CORP), *others])}, db=local_npm)
    assert result["vulnerabilities"]["MAL-2026-1"]["malicious"] and result["summary"]["vulnerabilities"]["malicious_packages"] == 1
    assert not mentions(sent, "corp-billing", CORP)
    assert [entry["status"] for entry in result["kept_back"]] == ["checked-locally"] and "names_not_sent" not in incomplete(result)


# ---- names that the options give ----

OWN = {"first_party_groups": ("com.corp",), "first_party_npm": ("@corp/", "corp-"), "first_party_pypi": ("corp_",)}
OWN_WORDS = ("corp", "Billing", "7.7.7")


def delivery():
    pom = """<project><modelVersion>4.0.0</modelVersion><groupId>com.corp.shop</groupId><artifactId>corp-shop</artifactId><version>7.7.7</version>
      <dependencies><dependency><groupId>com.corp.lib</groupId><artifactId>corp-lib</artifactId><version>7.7.7</version></dependency>
      <dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>"""
    own_jar = make_jar("com.corp.lib", "corp-lib", "7.7.7", {"com/corp/lib/Billing.class": make_class("com/corp/lib/Billing")})
    public_jar = make_jar("org.example", "lib", "1.0", {"org/example/Parser.class": make_class("org/example/Parser")})
    return {
        "shop.war": make_zip({"WEB-INF/classes/com/corp/web/BillingController.class": make_class("com/corp/web/BillingController"),
                              "WEB-INF/lib/corp-lib-7.7.7.jar": own_jar, "WEB-INF/lib/lib-1.0.jar": public_jar}),
        "server/pom.xml": pom,
        "web/package-lock.json": lock([("@corp/ui", "7.7.7"), ("corp-charts", "7.7.7"), ("lodash", "4.17.20")]),
        "web/dist/corp-widget.min.js": "/*! corp-widget v7.7.7 */\n" + "!function(){var a=1;window.corpWidget=a}();" * 40,
        "tools/requirements.txt": "corp.billing==7.7.7\ncorp-reports\ndjango==3.2.0\n"}


def test_no_name_or_version_of_the_deliverers_own_is_sent(tmp_path):
    result, sent = scanned(tmp_path, delivery(), out=tmp_path / "out", class_search=True, **OWN)
    assert mentions(sent, "lodash") and mentions(sent, "django") and mentions(sent, "org.example")
    assert mentions(sent, *OWN_WORDS) == []
    assert not [name for name in named(result) if "corp" in name]


def test_every_request_is_in_the_record_with_what_it_was_for(tmp_path):
    out = tmp_path / "out"
    result, _ = scanned(tmp_path, delivery(), out=out, class_search=True)
    transport_calls = ScriptedTransport(osv())
    app = tmp_path / "app"
    # Again without a cache, to hold each of the requests against the record.
    result = scan([app], Net(tmp_path / "another", transport=transport_calls, sleep=lambda s: None), Options(class_search=True),
                  log=lambda m: None, files_dir=out)
    told = [json.loads(line) for line in (out / outgoing.FILE_NAME).read_text("utf-8").splitlines()]
    sent = [(method, url, json.loads(body) if body else None) for method, url, body in transport_calls.calls]
    assert sorted(((entry["method"], entry["url"], entry.get("body")) for entry in told for _ in range(entry["attempts"])),
                  key=str) == sorted(sent, key=str)
    assert all(entry["for"] for entry in told) and all(entry["names"] is not None for entry in told)
    requests = result["summary"]["requests"]
    assert requests["questions"] == len(told) and requests["services"] == len({entry["service"] for entry in told})
    assert f"{requests['questions']} requests" in render_summary(result)


def unreachable(method, url, body):
    raise OSError("no route to host")


@pytest.mark.parametrize("routes, said", [
    (osv(), ""), ({"": unreachable}, ", all of them without a usable answer"), ({"": (503, b"")}, ", all of them without a usable answer"),
    ({**osv(), "querybatch": (403, b"by order of the proxy")}, ", 1 of them without a usable answer")], ids=["all", "none", "errors", "one-not"])
def test_the_line_on_what_was_sent_says_how_much_of_it_got_no_answer(tmp_path, routes, said):
    """That a package is not there is an answer. What got none may have arrived: the line does not say that it was not sent."""
    out = tmp_path / "out"
    result, sent = scanned(tmp_path, {"package-lock.json": lock([("lodash", "4.17.20")])}, routes=routes, out=out)
    requests = result["summary"]["requests"]
    told = [json.loads(line) for line in (out / outgoing.FILE_NAME).read_text("utf-8").splitlines()]
    assert sent and requests["without_an_answer"] == sum(entry["answer"] == "none" for entry in told)
    [line] = [line for line in render_summary(result).splitlines() if line.startswith("sent out ")]
    assert f" in {requests['questions']} requests{said}; 0 answers from the cache (" in line


def test_a_single_request_without_an_answer_and_a_result_that_does_not_say():
    numbers = {"services": 1, "names": 1, "questions": 1, "from_cache": 0}
    assert outgoing.unanswered(numbers | {"without_an_answer": 1}) == ", without a usable answer"
    assert outgoing.unanswered(numbers) == outgoing.unanswered(numbers | {"without_an_answer": 0}) == ""     # one of 1.17.0 has no such number


def test_an_answer_from_the_cache_is_told_from_one_of_the_network(tmp_path):
    files, out = {"package-lock.json": lock([("lodash", "4.17.20")])}, tmp_path / "out"
    first, _ = scanned(tmp_path, files, out=out)
    second, sent = scanned(tmp_path, files, out=out)
    told = [json.loads(line) for line in (out / outgoing.FILE_NAME).read_text("utf-8").splitlines()]
    assert {entry["answer"] for entry in told} == {"cache"} and not sent and not any(entry["attempts"] for entry in told)
    assert first["summary"]["requests"]["questions"] == len(told) and second["summary"]["requests"] == {
        "services": 0, "names": 0, "questions": 0, "without_an_answer": 0, "from_cache": len(told)}
    assert "sent out     nothing" in render_summary(second)


def test_a_scan_that_breaks_off_leaves_what_it_had_asked(tmp_path):
    out = tmp_path / "out"

    def broken(method, url, body):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        scanned(tmp_path, {"package-lock.json": lock([("lodash", "4.17.20")])}, routes={"/vulns/": broken, **osv()}, out=out)
    assert "lodash" in (out / outgoing.UNFINISHED_FILE_NAME).read_text("utf-8") and not (out / outgoing.FILE_NAME).exists()
    scanned(tmp_path, {}, out=out)
    assert (out / outgoing.FILE_NAME).exists() and not (out / outgoing.UNFINISHED_FILE_NAME).exists()


def test_a_name_that_no_registry_has_is_listed_with_the_option_that_keeps_it_here(tmp_path):
    result, _ = scanned(tmp_path, delivery())
    options = {(entry["option"], entry["prefix"]) for entry in result["names_not_published"]}
    assert ("--first-party-npm", "@corp/") in options and ("--first-party-pypi", "corp-billing") in options
    assert ("--first-party-group", "com.corp.lib") in options
    assert not any("lodash" in prefix or "django" in prefix for _, prefix in options)
    assert "--first-party-npm @corp/" in render_summary(result)


def test_a_group_below_another_goes_with_it():
    missing = [("maven", "com.corp:a"), ("maven", "com.corp.lib:b"), ("maven", "com.corporate:c"), ("maven", "org.example:gone")]
    assert [(entry["prefix"], entry["names"]) for entry in registries.own_looking(missing, [("maven", "org.example:lib")])] == [
        ("com.corp", ["com.corp.lib:b", "com.corp:a"]), ("com.corporate", ["com.corporate:c"])]
    # A name of another registry has no groups, and one that is known is nobody's own, whatever the registry answered.
    missing = [("npm", "corp"), ("npm", "corp.lib"), ("npm", "lodash"), ("pypi", "Django")]
    assert [entry["prefix"] for entry in registries.own_looking(missing, [])] == ["corp", "corp.lib"]


# ---- the record, the comparison and the gate ----

@pytest.mark.parametrize("url, payload, names", [
    ("https://api.osv.dev/v1/querybatch", {"queries": [{"package": {"ecosystem": "npm", "name": "a"}, "version": "1"}]}, [Named("npm", "a", "1")]),
    ("https://api.osv.dev/v1/vulns/GHSA-1", None, []),
    ("https://api.deps.dev/v3/systems/npm/packages/%40a%2Fb/versions/1.0", None, [Named("npm", "@a/b", "1.0")]),
    ("https://repo1.maven.org/maven2/org/example/lib/1.0/lib-1.0.pom", None, [Named("maven", "org.example:lib", "1.0")]),
    ("https://repo1.maven.org/maven2/org/example/lib/maven-metadata.xml", None, [Named("maven", "org.example:lib")]),
    ("https://registry.npmjs.org/@a%2Fb", None, [Named("npm", "@a/b")]),
    ("https://pypi.org/pypi/django/3.2/json", None, [Named("pypi", "django", "3.2")]),
    ("https://registry.npmjs.org/@a/b", None, [Named("npm", "@a/b")]),
    ("https://pypi.org/simple/django/", None, [Named("pypi", "django")]),
    ("https://search.maven.org/solrsearch/select?q=g:%22org.example%22", None, [Named("group", "org.example")]),
    ("https://search.maven.org/solrsearch/select?q=something", None, None),
    ("https://files.pythonhosted.org/packages/a/b/c/Django-3.2-py3-none-any.whl.metadata", None, [Named("pypi", "django", "3.2")]),
    ("https://nowhere.example/x", None, None)])
def test_the_names_that_a_request_tells(url, payload, names):
    assert names_in(url, payload) == names


def test_the_names_that_a_request_to_a_repository_of_the_option_tells():
    address = "https://nexus.corp.example/repository/releases"
    assert names_in(f"{address}/org/example/lib/1.0/lib-1.0.pom", None, ("https://other.example", address)) == [Named("maven", "org.example:lib", "1.0")]


def test_a_question_is_written_with_what_was_sent_and_without_the_password():
    record = outgoing.Record()
    with outgoing.about("lib.jar"):
        one = record.question("GET", "https://registry.npmjs.org/lodash", "https://me:secret@npm.corp.example:8443/lodash", None, "bytes=0-9")
    outside = record.question("GET", "https://registry.npmjs.org/lodash", "https://me:secret@npm.corp.example:8443/lodash", None, None)
    with outgoing.about("lib.jar", "other.jar"):
        assert record.question("GET", "https://registry.npmjs.org/lodash", "https://me:secret@npm.corp.example:8443/lodash", None, "bytes=0-9") is one
    assert record.goes_out(one)
    one.led_to.append("https://me:secret@cdn.corp.example/lodash")
    one.answered(200)
    one.answered(200, outgoing.CACHE)       # asked again, it is in the cache by then
    told = one.written()
    assert told.pop("time") and told == {
        "service": "npm.corp.example", "method": "GET", "url": "https://npm.corp.example:8443/lodash", "range": "bytes=0-9", "names": ["lodash"],
        "for": ["lib.jar", "other.jar"], "answer": "network", "status": 200, "attempts": 1, "redirected_to": ["https://cdn.corp.example/lodash"]}
    # Another part of it is another question, and one that nobody was asked is none.
    assert outside is not one and record.questions() == [one] and "range" not in outside.written() and outside.written()["for"] == ["lodash"]
    assert record.goes_out(outside)
    assert record.questions() == [one, outside]             # it had no answer, but was sent


def test_a_question_that_was_asked_for_one_and_then_for_another_is_told_for_both():
    record, asked = outgoing.Record(), ("GET", "https://registry.npmjs.org/lodash", "https://registry.npmjs.org/lodash", None, None)
    for name in ("lib.jar", "other.jar"):
        with outgoing.about(name):
            question = record.question(*asked)
    assert question.written()["for"] == ["lib.jar", "other.jar"]


def test_a_group_is_public_with_one_that_is_known_above_or_below_it():
    assert outgoing.is_public_group("com.acme")         # no scan that could keep a name to itself
    record = outgoing.Record()
    record.public_groups = {"org.example.build"}
    with outgoing.recorded(record):
        assert [group for group in ("org.example.build", "org.example", "org.example.build.tools", "org.example.builder", "com.acme")
                if outgoing.is_public_group(group)] == ["org.example.build", "org.example", "org.example.build.tools"]


def test_the_record_can_be_read_whatever_a_name_has_in_it(tmp_path):
    record = outgoing.Record()
    question = record.question("POST", "https://api.osv.dev/v1/query", "https://api.osv.dev/v1/query",
                               {"package": {"ecosystem": "npm", "name": "a\ud800\x1b[2J"}, "version": "1"}, None)
    assert record.goes_out(question)
    record.write(tmp_path / "requests.jsonl")
    text = (tmp_path / "requests.jsonl").read_text("utf-8")
    assert "\x1b" not in text and json.loads(text)["attempts"] == 1


def test_a_package_that_one_registry_has_is_published():
    """What OSV answers of a name says nothing of whether there is such a package, nor does a request that names several."""
    record = outgoing.Record()

    def asked(url, status, payload=None):
        question = record.question("GET", url, url, payload, None)
        assert record.goes_out(question)
        question.answered(status)
    central, nexus = "https://repo1.maven.org/maven2/org/example/{0}/1.0/{0}-1.0.pom", "https://api.deps.dev/v3/systems/maven/packages/org.example%3A{}/versions/1.0"
    asked(central.format("there"), 404), asked(nexus.format("there"), 200), asked(central.format("gone"), 404)
    asked("https://registry.npmjs.org/corp-gone", 404)
    asked("https://api.osv.dev/v1/query", 200, {"package": {"ecosystem": "npm", "name": "corp-gone"}, "version": "1"})
    asked("https://api.osv.dev/v1/querybatch", 404, {"queries": [{"package": {"ecosystem": "npm", "name": name}, "version": "1"} for name in ("one", "two")]})
    assert record.not_published() == {("maven", "org.example:gone"), ("npm", "corp-gone")}
    assert record.summary() == {"services": 4, "names": 5, "questions": 6, "without_an_answer": 0, "from_cache": 0}


def test_the_versions_of_a_package_are_one_name():
    record = outgoing.Record()
    for version in ("1.0", "2.0"):
        assert record.goes_out(record.question("GET", url := f"https://pypi.org/pypi/django/{version}/json", url, None, None))
    assert record.summary()["names"] == 1


def test_what_a_scan_says_of_itself_ends_with_it():
    record = outgoing.Record(Own(npm=("@corp/",)))
    with outgoing.recorded(record), outgoing.about("lib.jar"):
        assert outgoing.current() is record and outgoing.keeps("npm", "@corp/ui") and not outgoing.keeps("npm", "lodash")
    assert outgoing.current() is None and not outgoing.keeps("npm", "@corp/ui")
    later = outgoing.Record()
    assert later.question("GET", "https://registry.npmjs.org/a", "https://registry.npmjs.org/a", None, None).written()["for"] == ["a"]


@pytest.mark.parametrize("ecosystem, name, is_own", [
    ("maven", "com.corp:x", True), ("maven", "com.corp.a:x", True), ("maven", "com.corporate:x", False),
    ("npm", "@corp/a", True), ("npm", "lodash", False), ("pypi", "Corp.Billing", True), ("pypi", "corporate", False)])
def test_which_names_the_options_make_the_deliverers_own(ecosystem, name, is_own):
    assert Own(("com.corp",), ("@corp/",), ("corp_",)).has(ecosystem, name) is is_own


def test_an_empty_prefix_makes_nothing_the_deliverers_own():
    own = Own(("",), ("",), ("",))
    assert not any(own.has(*package) for package in (("maven", "a:b"), ("npm", "a"), ("pypi", "a")))


def test_a_finding_of_a_package_that_is_kept_back_now_is_not_fixed(tmp_path):
    routes = osv([advisory("GHSA-corp", "npm", "corp-billing")])
    old, _ = scanned(tmp_path / "old", {"package-lock.json": lock([("corp-billing", "1.0.0")])}, routes=routes)
    new, _ = scanned(tmp_path / "new", {"package-lock.json": lock([("corp-billing", "1.0.0")], CORP)}, routes=routes)
    row, = comparison.compare_results(old, new)["findings"]
    assert (row["status"], row["reason"]) == ("unconfirmed", "not-checked")


def test_nothing_goes_out_once_the_scan_has_ended(tmp_path):
    """A lookup in another thread goes on until it notices that the scan was broken off."""
    transport, record = ScriptedTransport({"": {}}), outgoing.Record(Own())
    net = Net(tmp_path, transport=transport, sleep=lambda s: None)
    with outgoing.recorded(record):
        net.get_json("https://registry.npmjs.org/lodash")
        record.close()
        with pytest.raises(NetError, match="the scan has ended"):
            net.get_json("https://registry.npmjs.org/express")
    assert len(transport.calls) == 1 and [question.url for question in record.questions()] == ["https://registry.npmjs.org/lodash"]


def test_a_scan_that_is_broken_off_closes_its_record_before_it_is_written(tmp_path, monkeypatch):
    kept = []

    def broken_off(self, path):
        kept.append(self)
        assert self.goes_out(outgoing.Question("GET", "https://registry.npmjs.org/express", None, None, [], "")) is False

    def batch(method, url, body):
        raise KeyboardInterrupt
    monkeypatch.setattr(outgoing.Record, "write", broken_off)
    with pytest.raises(KeyboardInterrupt):
        scanned(tmp_path, {"package-lock.json": lock([("lodash", "4.17.20")])}, routes={"querybatch": batch}, out=tmp_path / "out")
    assert len(kept) == 1


# ---- what a public answer names ----

def pom_of(group, artifact, parent=None, relocated_to=None, licenses=""):
    above = f"<parent><groupId>{parent[0]}</groupId><artifactId>{parent[1]}</artifactId><version>1</version></parent>" if parent else ""
    moved = f"<distributionManagement><relocation><groupId>{relocated_to}</groupId></relocation></distributionManagement>" if relocated_to else ""
    return (f"<project><modelVersion>4.0.0</modelVersion>{above}<groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
            f"<version>1.0</version>{licenses}{moved}</project>").encode()


def test_a_name_that_a_published_pom_gives_is_not_taken_for_one_of_your_own(tmp_path):
    """The parent of a published artifact that was never published itself: whoever asks for the one is led to the other."""
    jar = make_jar("org.example", "lib", "1.0", {"org/example/Parser.class": make_class("org/example/Parser")})
    routes = {"org/example/lib/1.0/lib-1.0.pom": pom_of("org.example", "lib", ("org.hidden", "parent")), **osv([])}
    result, sent = scanned(tmp_path, {"lib-1.0.jar": jar}, routes=routes)
    assert mentions(sent, "org/hidden/parent")
    assert result["names_not_published"] == []
    # The same name in a file of the delivery alone is one that nobody but the deliverer knows of.
    own = make_jar("org.hidden", "parent", "1", {"org/hidden/Billing.class": make_class("org/hidden/Billing")})
    result, _ = scanned(tmp_path / "own", {"parent-1.jar": own}, routes=osv([]))
    assert [entry["prefix"] for entry in result["names_not_published"]] == ["org.hidden"]


@pytest.mark.parametrize("is_published", [True, False])
def test_what_a_published_jar_has_inside_is_no_name_of_your_own(tmp_path, is_published):
    """A library that was merged into a published one and never published by itself. In a jar that no registry has, it can be the deliverer's."""
    host = make_zip({f"META-INF/maven/{group}/{name}/pom.properties": f"groupId={group}\nartifactId={name}\nversion=1.0\n"
                     for group, name in (("org.example", "host"), ("org.hidden", "part"))}
                    | {"org/example/Parser.class": make_class("org/example/Parser"), "org/hidden/Part.class": make_class("org/hidden/Part")})
    digest = urllib.parse.quote(base64.b64encode(hashlib.sha1(host).digest()).decode(), safe="")
    known = {f"hash.value={digest}": {"results": [{"version": {"versionKey": {
        "system": "MAVEN", "name": "org.example:host", "version": "1.0"}}}]}} if is_published else {}
    result, _ = scanned(tmp_path, {"host-1.0.jar": host}, routes={**known, **osv([])})
    assert {c["name"] for c in result["components"]} == {"org.example:host", "org.hidden:part"}
    assert "org.hidden" in str(result["names_not_published"]) or is_published
    assert not (is_published and result["names_not_published"])


def test_that_a_registry_names_one_package_does_not_clear_the_others_of_its_group(tmp_path):
    """A published jar has one of the group inside. Another that only the delivery has may still be the deliverer's, and its name was sent."""
    inside = {f"META-INF/maven/{group}/{name}/pom.properties": f"groupId={group}\nartifactId={name}\nversion=1.0\n"
              for group, name in (("org.example", "host"), ("org.hidden", "part"))}
    host = make_zip(inside | {"org/example/Parser.class": make_class("org/example/Parser"), "org/hidden/Part.class": make_class("org/hidden/Part")})
    alone = make_zip({"META-INF/maven/org.hidden/billing/pom.properties": "groupId=org.hidden\nartifactId=billing\nversion=1.0\n",
                      "org/hidden/Billing.class": make_class("org/hidden/Billing")})
    digest = urllib.parse.quote(base64.b64encode(hashlib.sha1(host).digest()).decode(), safe="")
    result, _ = scanned(tmp_path, {"host-1.0.jar": host, "billing-1.0.jar": alone}, routes={f"hash.value={digest}": {
        "results": [{"version": {"versionKey": {"system": "MAVEN", "name": "org.example:host", "version": "1.0"}}}]}, **osv([])})
    assert [entry["names"] for entry in result["names_not_published"]] == [["org.hidden:billing"]]


def test_a_changed_copy_of_a_published_jar_does_not_make_public_what_is_in_it(tmp_path):
    """One copy is the published file. The other has a part more, which came from whoever changed it."""
    own = {"META-INF/maven/org.example/host/pom.properties": "groupId=org.example\nartifactId=host\nversion=1.0\n",
           "org/example/Parser.class": make_class("org/example/Parser")}
    published = make_zip(own)
    changed = make_zip(own | {"org/hidden/Part.class": make_class("org/hidden/Part"),
                              "META-INF/maven/org.hidden/part/pom.properties": "groupId=org.hidden\nartifactId=part\nversion=1.0\n"})
    digest = urllib.parse.quote(base64.b64encode(hashlib.sha1(published).digest()).decode(), safe="")
    routes = {f"hash.value={digest}": {"results": [{"version": {"versionKey": {"system": "MAVEN", "name": "org.example:host", "version": "1.0"}}}]}, **osv([])}
    result, _ = scanned(tmp_path, {"a/host-1.0.jar": published, "b/host-1.0.jar": changed}, routes=routes)
    [host] = [item for item in result["components"] if item["name"] == "org.example:host"]
    assert sorted(file["confidence"] for file in host["files"]) == ["declared", "exact"]
    assert [entry["names"] for entry in result["names_not_published"]] == [["org.hidden:part"]]


def test_where_a_pom_of_the_public_repository_says_that_an_artifact_moved_is_public(tmp_path):
    routes = {"lib-1.0.pom": pom_of("org.example", "lib", relocated_to="org.moved")}
    for repositories, there, expected in (((), "repo1.maven.org", {("maven", "org.moved:lib")}), (("https://nexus.corp.example/maven",), "nexus.corp.example", set())):
        record = outgoing.Record()
        net = Net(tmp_path / there, transport=ScriptedTransport({f"{there}{path}": body for path, body in (
            (("/maven2" if not repositories else "/maven") + "/org/example/lib/1.0/lib-1.0.pom", routes["lib-1.0.pom"]),)}), sleep=lambda s: None)
        with outgoing.recorded(record):
            assert upgrades.relocation(net, "org.example:lib", "1.0", repositories)[0] == "org.moved:lib"
        assert record.told_by_registries == expected


def test_what_a_repository_of_ones_own_names_is_not_public(tmp_path):
    record = outgoing.Record()
    net = Net(tmp_path, transport=ScriptedTransport({"nexus.corp.example": pom_of("com.corp", "lib", ("com.corp", "parent"))}), sleep=lambda s: None)
    with outgoing.recorded(record):
        maven.published_licenses(net, ("com.corp", "lib", "1.0"), "https://nexus.corp.example/maven")
        assert maven.published_poms(net, ("com.corp", "lib", "1.0"), ("https://nexus.corp.example/maven",))
    assert record.told_by_registries == set()
    net = Net(tmp_path / "b", transport=ScriptedTransport({"lib-1.0.pom": pom_of("org.example", "lib", ("org.hidden", "parent"))}), sleep=lambda s: None)
    with outgoing.recorded(record):
        maven.published_licenses(net, ("org.example", "lib", "1.0"))
    assert record.told_by_registries == {("maven", "org.hidden:parent")}
    with outgoing.recorded(record := outgoing.Record()):
        maven.published_poms(net, ("org.example", "lib", "1.0"))
    assert record.told_by_registries == {("maven", "org.hidden:parent")}


# ---- the license that a component has none of ----

def test_a_license_that_was_not_looked_up_is_apart_from_one_that_nobody_states(tmp_path):
    files = {"package-lock.json": lock([("corp-gone", "1.0.0"), ("lodash", "4.17.20"), ("express", "4.0.0")])}
    routes = {"npm/packages/lodash": {"licenses": ["MIT"]}, "npm/packages/express": {"licenses": []}, **osv([])}
    result, _ = scanned(tmp_path, files, routes=routes, first_party_npm=("corp-",))
    rows = {item["name"]: item for item in result["components"]}
    assert "looked_up" not in rows["lodash"]["license"] and rows["express"]["license"]["looked_up"] is True
    assert [why_no_license(rows[name], result) for name in ("express",)] == ["looked up, none found"]
    offline = scan([tmp_path / "app"], Net(tmp_path / "empty", transport=ScriptedTransport({}), offline=True), Options(), log=lambda m: None)
    assert {item["license"]["looked_up"] for item in offline["components"]} == {False}
    # Nor where the registry failed, or where the name was not sent to it.
    files = {"package-lock.json": lock([("corp-billing", "1.0.0"), ("express", "4.0.0"), ("lodash", "4.17.20")], CORP)}
    failed, _ = scanned(tmp_path / "failed", files, routes={**routes, "npm/packages/lodash": Served(b"", 500)})
    assert {item["name"]: item["license"].get("looked_up") for item in failed["components"]} == {"corp-billing": False, "express": True, "lodash": False}
    assert offline["summary"]["incomplete"]["licenses_not_looked_up"] == len(offline["components"])
    write_all(result, tmp_path / "out")
    with (tmp_path / "out" / "components.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert {row["name"]: row["why no license"] for row in csv.DictReader(handle) if row["ecosystem"] == "npm"} == {
            "lodash": "", "express": "looked up, none found"}


@pytest.mark.parametrize("license_, licenses, said", [
    ({"family": "unknown", "looked_up": False}, True, "not looked up"), ({"family": "unknown", "looked_up": True}, True, "looked up, none found"),
    ({"family": "unknown"}, True, "not known"), ({"family": "unknown"}, False, "not looked up"), (None, False, "not looked up")])
def test_why_a_component_has_no_license(license_, licenses, said):
    """Results of earlier versions do not tell what was asked."""
    assert why_no_license({"license": license_}, {"options": {"licenses": licenses}}) == said
