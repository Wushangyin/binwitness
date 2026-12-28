"""The delivered application as a product: what is said where NVD's records about it were not looked at, and the products that
the user names. NVD's records are those that test_nvd.py makes up."""
import csv
import io
import json

import pytest

from binwitness import comparison, products
from binwitness.cli import main
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import render_summary, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, make_class, make_jar, make_zip
from test_localdb import never
from test_nvd import world  # noqa: F401 (a fixture)

LIB = make_jar("org.example", "lib", "1.0", extra={"org/example/Lib.class": make_class("org/example/Lib")})
OWN = {"BOOT-INF/classes/com/acme/App.class": make_class("com/acme/App")}
NO_PRODUCT = "no NVD product is known for it, so its vulnerabilities as a product were not checked"


def of_pom(group, artifact, version):
    return {f"META-INF/maven/{group}/{artifact}/pom.properties": f"groupId={group}\nartifactId={artifact}\nversion={version}\n"}


def boot(coordinates=None, **more):
    return make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", **OWN, "BOOT-INF/lib/lib-1.0.jar": LIB,
                     **(of_pom(*coordinates) if coordinates else {}), **more})


def scan_of(tmp_path, entries, db, name="delivery", **options):
    root = tmp_path / name
    for at, data in entries.items():
        (root / at).parent.mkdir(parents=True, exist_ok=True)
        (root / at).write_bytes(data if isinstance(data, bytes) else data.encode())
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=never, sleep=lambda s: None)
    options = {"licenses": False, "upgrades": False, **options}
    return scan([root], net, Options(**options), log=lambda m: None, db=db)


def table(result, tmp_path, name):
    write_all(result, tmp_path / "out")
    return list(csv.DictReader(io.StringIO((tmp_path / "out" / name).read_text("utf-8-sig"))))


def opened(tmp_path, result, **config):
    if not (tmp_path / "out" / "binwitness.json").exists():
        write_all(result, tmp_path / "out")
    service = Service(Config(results=tmp_path / "results", lookup="local", **config),
                      net=Net(cache_dir=tmp_path / "cache", offline=True, transport=never))
    return service, service.open_result(str(tmp_path / "out"))["scan_id"]


# ---- what is said of the application ---------------------------------------------------------------------

@pytest.mark.parametrize("entries, options, said", [
    ({"shop.jar": boot(("com.shop", "shop", "3.1"))}, {},
     f"com.shop:shop 3.1: the advisories of its package were checked, none applies to this version; {NO_PRODUCT}"),
    ({"shop.jar": boot(("com.acme", "shop", "3.1"))}, {"first_party_groups": ("com.acme",)},
     f"shop.jar 3.1: it is first-party, so advisories of a package were not looked up; {NO_PRODUCT}"),
    ({"shop-3.1.jar": boot(("com.acme", "shop", "3.1"))}, {"first_party_groups": ("com.acme",)},
     f"shop-3.1.jar: it is first-party, so advisories of a package were not looked up; {NO_PRODUCT}"),
    ({"shop.war": make_zip({"WEB-INF/classes/com/acme/App.class": make_class("com/acme/App"), "WEB-INF/lib/lib-1.0.jar": LIB})}, {},
     f"shop.war: it does not say what package it is, so advisories of one were not looked up; {NO_PRODUCT}"),
    ({"shop/WEB-INF/classes/com/acme/App.class": make_class("com/acme/App"), "shop/WEB-INF/lib/lib-1.0.jar": LIB}, {},
     f"shop: it does not say what package it is, so advisories of one were not looked up; {NO_PRODUCT}"),
    ({"app/lib-1.0.jar": LIB, "app/package.json": '{"name": "app", "dependencies": {"left": "1.0"}}'}, {},
     "none of the components is known to be the application itself; NVD's records about a product were looked up only for the 1 that "
     "components are linked with"),
], ids=["a component", "first-party", "its version in its file's name", "a war without coordinates", "an unpacked war", "none is it"])
def test_that_the_application_was_not_looked_up_as_a_product_is_said_everywhere_in_the_same_words(
        tmp_path, world, entries, options, said):  # noqa: F811
    result = scan_of(tmp_path, entries, world, **options)
    assert result["summary"]["application"] == {"not_checked": [said], "hint": products.HINT}
    summary = render_summary(result)
    assert f"\napplication  {said}\n             {products.HINT}\n" in summary
    rows = table(result, tmp_path, "components.csv")
    marked = [row for row in rows if row["vulnerabilities as a product"]]
    if said.startswith("none of"):
        assert [(row["ecosystem"], row["vulnerabilities as a product"]) for row in marked] == [("APPLICATION", said)]
    else:
        name, _, rest = said.partition(": ")
        assert [f"{row['name']} {row['version']}".strip() for row in marked] == [name]
        assert [row["vulnerabilities as a product"] for row in marked] == [rest]
    service, scan_id = opened(tmp_path, result)
    assert service.overview(scan_id)["application"] == {"not_checked": [said], "hint": products.HINT}


def test_a_jar_that_was_delivered_alone_and_not_identified_is_the_application(tmp_path, world):  # noqa: F811
    path = tmp_path / "solo.jar"
    path.write_bytes(make_zip({"a/B.class": make_class("a/B")}))
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=never, sleep=lambda s: None)
    result = scan([path], net, Options(licenses=False, upgrades=False), log=lambda m: None, db=world)
    # Without a component there was nothing to look NVD's records up for.
    assert result["summary"]["application"]["not_checked"] == [
        "solo.jar: it could not be identified, so advisories of a package were not looked up; its vulnerabilities as a product were "
        "not checked (NVD's records were not looked at in this scan)"]


def test_the_components_table_has_as_many_cells_in_each_row(tmp_path, world):  # noqa: F811
    result = scan_of(tmp_path, {"shop.war": boot()}, world)
    write_all(result, tmp_path / "out")
    rows = list(csv.reader(io.StringIO((tmp_path / "out" / "components.csv").read_text("utf-8-sig"))))
    assert len({len(row) for row in rows}) == 1 and rows[-1][0] == "APPLICATION"


@pytest.mark.parametrize("entries, options", [
    ({"lib/lib-1.0.jar": LIB, "lib/solo.jar": make_jar("org.lonely", "solo", "1.0")}, {}),
    ({"solo.war": make_zip({"WEB-INF/classes/a/B.class": make_class("a/B"), "WEB-INF/lib/lib-1.0.jar": LIB,
                            **of_pom("org.lonely", "solo", "1.0")})}, {}),
    ({"shop.jar": boot(("com.shop", "shop", "3.1"))}, {"vulnerabilities": False}),
    ({"shop.jar": boot(("com.shop", "shop", "3.1"))}, {"products": ("example:lib:1.0",)}),
], ids=["libraries only", "the application is linked", "no vulnerability lookup", "the user named it"])
def test_it_is_not_said_where_it_is_not_so(tmp_path, world, entries, options):  # noqa: F811
    result = scan_of(tmp_path, entries, world, **options)
    assert "application" not in result["summary"] and "\napplication " not in render_summary(result)
    assert not any(row["vulnerabilities as a product"] for row in table(result, tmp_path, "components.csv"))
    service, scan_id = opened(tmp_path, result)
    assert "application" not in service.overview(scan_id)


def test_several_jars_given_one_by_one_are_libraries_like_those_in_a_folder(tmp_path, world):  # noqa: F811
    paths = [tmp_path / name for name in ("lib-1.0.jar", "other-2.0.jar")]
    for path, jar in zip(paths, (LIB, make_jar("org.other", "other", "2.0"))):
        path.write_bytes(jar)
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=never, sleep=lambda s: None)

    def said(*of):
        return scan(list(of), net, Options(licenses=False, upgrades=False), log=lambda m: None, db=world)["summary"].get("application")
    assert said(*paths) is None and said(*reversed(paths)) is None
    assert said(paths[1])["not_checked"][0].startswith("org.other:other 2.0: ")


def names(result):
    return [one.label for one in products.applications(result)]


def test_what_lies_in_an_application_is_a_part_of_it(tmp_path, world):  # noqa: F811
    own = make_jar("com.acme", "core", "1.0", extra={"com/acme/Core.class": make_class("com/acme/Core")})
    war = make_zip({"WEB-INF/classes/com/acme/App.class": make_class("com/acme/App"), "WEB-INF/lib/core-1.0.jar": own,
                    "WEB-INF/lib/lib-1.0.jar": LIB})
    beside = make_jar("com.acme", "tool", "2.0", extra={"com/acme/Tool.class": make_class("com/acme/Tool")})
    options = {"first_party_groups": ("com.acme",)}
    assert names(scan_of(tmp_path, {"shop.war": war, "bin/tool-2.0.jar": beside}, world, **options)) == ["shop.war", "tool-2.0.jar"]
    # Delivered twice it is still one.
    assert names(scan_of(tmp_path, {"a/shop.war": war, "b/shop.war": war}, world, name="twice", **options)) == ["shop.war"]
    # A jar that is all there is to scan, with a war in it.
    path = tmp_path / "installer.jar"
    path.write_bytes(make_zip({"com/acme/Install.class": make_class("com/acme/Install"), "shop.war": war}))
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=never, sleep=lambda s: None)
    result = scan([path], net, Options(licenses=False, upgrades=False, **options), log=lambda m: None, db=world)
    assert names(result) == ["installer.jar"]


def test_an_unpacked_war_without_classes_and_libraries_is_known_by_what_it_states(tmp_path, world):  # noqa: F811
    result = scan_of(tmp_path, {"shop/WEB-INF/web.xml": "<web-app/>", "lib/lib-1.0.jar": LIB,
                                **{f"shop/{at}": text for at, text in of_pom("com.shop", "shop", "3.1").items()}}, world)
    assert names(result) == ["com.shop:shop 3.1"]


def test_a_project_of_which_only_a_lockfile_was_delivered_is_one(tmp_path, world):  # noqa: F811
    lock = json.dumps({"name": "web", "lockfileVersion": 3, "packages": {"": {"name": "web"}, "node_modules/left": {"version": "1.0.0"}}})
    result = scan_of(tmp_path, {"web/package-lock.json": lock, "lib/lib-1.0.jar": LIB}, world)
    [said] = result["summary"]["application"]["not_checked"]
    assert said.startswith("none of the components is known to be the application itself")


def test_that_the_advisories_of_its_package_could_not_be_looked_up_is_said(tmp_path, world):  # noqa: F811
    result = scan_of(tmp_path, {"shop.jar": boot(("com.shop", "shop", "3.1"))}, world)
    next(item for item in result["components"] if item["name"] == "com.shop:shop")["vulnerabilities_checked"] = False
    assert products.told(result) == [f"com.shop:shop 3.1: the advisories of its package could not be looked up; {NO_PRODUCT}"]


def test_a_module_of_the_same_project_that_is_linked_is_named(tmp_path, world):  # noqa: F811
    result = scan_of(tmp_path, {"web.jar": boot(("org.example", "web", "1.0"))}, world)
    [said] = result["summary"]["application"]["not_checked"]
    assert said.startswith("org.example:web 1.0: ") and said.endswith(
        f"{NO_PRODUCT} (those of org.example:lib 1.0, of the same project, were, as example:lib)")
    other = scan_of(tmp_path, {"web.jar": boot(("org.example", "web", "2.0"))}, world, name="other")
    assert "same project" not in other["summary"]["application"]["not_checked"][0]


def test_without_nvds_records_that_is_what_is_said(tmp_path):
    from binwitness.localdb import LocalDb
    from test_localdb import fetcher, osv_zip
    from test_nvd import OSV_RECORDS

    LocalDb(tmp_path / "db").sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(*OSV_RECORDS)})),
                                  log=lambda m: None)
    result = scan_of(tmp_path / "known", {"shop.jar": boot(("com.shop", "shop", "3.1"))}, LocalDb.open(tmp_path / "db"))
    assert result["summary"]["application"]["not_checked"][0].endswith(
        "its vulnerabilities as a product were not checked (NVD's records were not looked at in this scan)")
    lock = json.dumps({"name": "web", "lockfileVersion": 3, "packages": {"": {"name": "web"}, "node_modules/left": {"version": "1.0.0"}}})
    result = scan_of(tmp_path / "unknown", {"web/package-lock.json": lock}, LocalDb.open(tmp_path / "db"))
    assert result["summary"]["application"]["not_checked"] == [
        "none of the components is known to be the application itself; its vulnerabilities as a product were not checked"]


def test_a_component_that_is_the_application_says_so_over_mcp(tmp_path, world):  # noqa: F811
    result = scan_of(tmp_path, {"shop.jar": boot(("com.shop", "shop", "3.1"))}, world)
    service, scan_id = opened(tmp_path, result)
    shown = service.get_component(scan_id, "com.shop:shop")["component"]
    assert shown["as_a_product"]["not_checked"].endswith(NO_PRODUCT) and shown["as_a_product"]["hint"] == products.HINT
    assert "as_a_product" not in service.get_component(scan_id, "org.example:lib")["component"]


# ---- it is no component ----

NOT_LISTED = "the name of its package is on no public list, so there are no advisories of that to look up"


def its_own(result):
    return [(one["name"], one["version"], one["why_no_component"], one["locations"]) for one in result["applications"]]


@pytest.mark.judged("org.example:lib")
@pytest.mark.parametrize("entries, at", [
    ({"shop.jar": boot(("com.shop", "shop", "3.1"))}, "shop.jar"),
    ({"shop.war": make_zip({"WEB-INF/lib/lib-1.0.jar": LIB, **of_pom("com.shop", "shop", "3.1")})},
     "shop.war!/META-INF/maven/com.shop/shop/pom.properties"),
    ({"shop/WEB-INF/lib/lib-1.0.jar": LIB, **{f"shop/{at}": text for at, text in of_pom("com.shop", "shop", "3.1").items()}},
     "shop/META-INF/maven/com.shop/shop/pom.properties"),
], ids=["a jar", "a war", "an unpacked war"])
def test_what_was_delivered_is_no_component_of_itself(tmp_path, world, entries, at):  # noqa: F811
    result = scan_of(tmp_path, entries, world)
    assert [item["name"] for item in result["components"]] == ["org.example:lib"]
    assert its_own(result) == [("com.shop:shop", "3.1", "name-not-public", [f"delivery/{at}"])]
    said = f"com.shop:shop 3.1: {NOT_LISTED}; {NO_PRODUCT}"
    assert result["summary"]["application"]["not_checked"] == [said] and f"\napplication  {said}\n" in render_summary(result)
    *_, row = table(result, tmp_path, "components.csv")
    assert (row["ecosystem"], row["name"], row["confidence"]) == ("APPLICATION", "com.shop:shop 3.1", "name-not-public")
    # A jar is a file of the delivery, and stays one in the SBOM.
    files = {part["name"]: part["type"] for part in json.loads((tmp_path / "out" / "sbom.cdx.json").read_text("utf-8"))["components"]}
    assert files == {"lib": "library", **({"shop.jar": "file"} if at == "shop.jar" else {})}
    service, scan_id = opened(tmp_path, result)
    assert service.overview(scan_id)["application"]["not_checked"] == [said]


@pytest.mark.judged("org.example:lib", "com.shop:shop")
def test_an_application_that_is_published_as_a_package_is_a_component(tmp_path, world):  # noqa: F811
    """There are advisories of such."""
    result = scan_of(tmp_path, {"shop.jar": boot(("com.shop", "shop", "3.1"))}, world)
    assert [item["name"] for item in result["components"]] == ["com.shop:shop", "org.example:lib"] and not its_own(result)


@pytest.mark.judged("org.example:lib")
def test_what_is_a_part_of_another_application_is_a_component_there(tmp_path, world):  # noqa: F811
    tool = boot(("com.shop", "tool", "1.0"))
    result = scan_of(tmp_path, {
        "shop.jar": boot(("com.shop", "shop", "3.1"), **{"BOOT-INF/lib/tool-1.0.jar": tool, "BOOT-INF/lib/client-2.0.jar": make_jar(
            "com.shop", "client", "2.0"), "BOOT-INF/lib/inner.war": make_zip({"WEB-INF/web.xml": "<web-app/>", **of_pom("com.shop", "inner", "1.0")})}),
        "tool.jar": tool, "beside-1.0.jar": make_jar("com.shop", "beside", "1.0")}, world)
    assert [item["name"] for item in result["components"]] == [
        "com.shop:beside", "com.shop:client", "com.shop:inner", "com.shop:tool", "org.example:lib"]
    assert [name for name, *_ in its_own(result)] == ["com.shop:shop"]


@pytest.mark.judged("org.example:lib")
def test_of_several_names_in_a_war_nothing_tells_which_is_its_own(tmp_path, world):  # noqa: F811
    war = make_zip({"WEB-INF/lib/lib-1.0.jar": LIB, **of_pom("com.shop", "shop", "3.1"), **of_pom("com.shop", "overlay", "1.0")})
    result = scan_of(tmp_path, {"shop.war": war}, world)
    assert [item["name"] for item in result["components"]] == ["com.shop:overlay", "com.shop:shop", "org.example:lib"] and not its_own(result)


@pytest.mark.judged("org.example:lib")
def test_a_jar_that_is_all_there_was_to_scan_is_no_component_of_itself(tmp_path, world):  # noqa: F811
    def alone(jar, **options):
        path = tmp_path / "solo-1.0.jar"
        path.write_bytes(jar)
        net = Net(cache_dir=tmp_path / "cache", offline=True, transport=never, sleep=lambda s: None)
        return scan([path], net, Options(licenses=False, upgrades=False, **options), log=lambda m: None, db=world)
    result = alone(make_jar("com.shop", "solo", "1.0", extra={"com/shop/Solo.class": make_class("com/shop/Solo")}))
    assert result["components"] == [] and its_own(result) == [("com.shop:solo", "1.0", "name-not-public", ["solo-1.0.jar"])]
    assert [jar["coordinate"] for jar in result["first_party"]] == ["com.shop:solo:1.0"]
    # A library that is published is what the scan is about.
    result = alone(LIB)
    assert [item["name"] for item in result["components"]] == ["org.example:lib"] and result["applications"] == []


@pytest.mark.judged("org.example:lib")
def test_a_war_of_the_users_own_group_is_told_with_its_name(tmp_path, world):  # noqa: F811
    war = make_zip({"WEB-INF/lib/lib-1.0.jar": LIB, **of_pom("com.shop", "shop", "3.1")})
    result = scan_of(tmp_path, {"shop.war": war}, world, first_party_groups=("com.shop",))
    assert [why for _, _, why, _ in its_own(result)] == ["first-party"]
    assert products.told(result) == [f"com.shop:shop 3.1: it is first-party, so advisories of a package were not looked up; {NO_PRODUCT}"]


@pytest.mark.judged("org.example:lib")
def test_a_scan_of_an_older_version_listed_it_and_nothing_was_removed(tmp_path, world, monkeypatch):  # noqa: F811
    from binwitness.maven_names import Public

    entries = {"shop.jar": boot(("com.shop", "shop", "3.1"))}
    new = scan_of(tmp_path, entries, world, name="new")
    with monkeypatch.context() as patch:
        patch.setattr(Public, "why_not", lambda self, *_, **__: None)
        old = scan_of(tmp_path, entries, world, name="old")
        beside = scan_of(tmp_path, {**entries, "web.war": make_zip({"WEB-INF/lib/shop.jar": entries["shop.jar"]})}, world, name="beside")
    assert [item["name"] for item in old["components"]] == ["com.shop:shop", "org.example:lib"]
    nothing = {"added": [], "removed": [], "changed": []}
    assert comparison.compare_results(old, new)["components"] == nothing == comparison.compare_results(new, old)["components"]
    # What is called the same and lies elsewhere is a library: another version of it, or one with a version that is told to change.
    library = {"purl": "pkg:maven/com.shop/shop@2.0", "ecosystem": "maven", "name": "com.shop:shop", "version": "2.0", "locations": [
        "old/lib/shop.jar"], "scope": "runtime", "files": [], "contained_in": [], "evidence": [], "license": None, "vulnerabilities": []}
    with_it = {**old, "components": [*old["components"], library]}
    assert comparison.compare_results(with_it, new)["components"] == {**nothing, "removed": ["pkg:maven/com.shop/shop@2.0"]}
    assert comparison.compare_results(new, with_it)["components"] == {**nothing, "added": ["pkg:maven/com.shop/shop@2.0"]}
    # The next version of it is still the application, and so is one that was all there was to scan.
    [item] = [item for item in old["components"] if item["name"] == "com.shop:shop"]
    other = {**item, "purl": "pkg:maven/com.shop/shop@3.0", "version": "3.0"}
    for name, inputs in (("old/shop-3.0.jar", old["inputs"]), ("before.jar", [{"name": "before.jar", "type": "file"}])):
        was = {**old, "inputs": inputs, "components": [{**other, "locations": [name]}]}
        assert "pkg:maven/com.shop/shop@3.0" not in comparison.compare_results(was, new)["components"]["removed"]
    # Where it was a library of another application, that is gone.
    assert comparison.compare_results(beside, new)["components"]["removed"] == ["pkg:maven/com.shop/shop@3.1"]
    # Where it had a finding, what became of that is told.
    old["vulnerabilities"]["GHSA-shop"] = {"id": "GHSA-shop", "aliases": [], "severity": "HIGH", "affects": {"pkg:maven/com.shop/shop@3.1": {}}}
    found = comparison.compare_results(old, new)
    assert [(finding["id"], finding["package"], finding["status"], finding["reason"]) for finding in found["findings"]] == [
        ("GHSA-shop", "com.shop:shop", "unconfirmed", "not-checked")]


# ---- the names -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, expected", [
    ("Example:Lib:1.0", ("example", "lib", "1.0")), ("a:b\\:c:2", ("a", "b:c", "2")),
    ("cpe:2.3:a:example:lib:1.0:*:*:*:*:*:*:*", ("example", "lib", "1.0")),
    ("cpe:2.3:a:example:lib:1.0:rc1:*:*:*:*:*:*", ("example", "lib", "1.0-rc1")),
])
def test_a_product_is_read(text, expected):
    named = products.parse(text)
    assert (named.vendor, named.product, named.version) == expected


@pytest.mark.parametrize("text, why", [
    ("example:lib", "vendor:product:version"), ("lib", "vendor:product:version"), ("example::1.0", "vendor:product:version"),
    ("example:lib:latest", "no version"), ("a:b:c:1", "vendor:product:version"),
    ("cpe:2.3:o:example:os:1.0:*:*:*:*:*:*:*", "of an application"), ("cpe:/a:example:lib:1.0", "of an application"),
])
def test_what_is_no_product_and_version_is_refused(text, why):
    with pytest.raises(ValueError, match=why):
        products.parse(text)


def test_products_are_found_by_a_part_of_either_name(world):  # noqa: F811
    assert products.find(world, "LIB")[0][:2] == ("example", "lib")
    assert {row[:2] for row in products.find(world, "example")} == {("example", "lib"), ("example", "appliance")}
    assert [row[:2] for row in products.find(world, "exam:appl")] == [("example", "appliance")]
    assert products.find(world, "nothing-like-it") == [] == products.find(world, " ")
    assert products.find(world, "solo") == [("lonely", "solo", 3)] and products.find(world, "lonely:lib") == []


def test_the_nearest_names_come_first():
    class Store:
        def nvd_products(self):
            return [("tools", "lib-x", 50), ("mylib", "zip", 100), ("lib", "tool", 9), ("small", "lib", 1), ("big", "lib", 7)]
    assert [f"{vendor}:{product}" for vendor, product, _ in products.find(Store(), "lib")] == [
        "big:lib", "small:lib", "lib:tool", "tools:lib-x", "mylib:zip"]


def test_a_product_that_is_named_twice_is_looked_up_once(tmp_path, world):  # noqa: F811
    result = scan_of(tmp_path, {"lib.jar": LIB}, world, products=("example:lib:1.0", "Example:Lib:1.0"))
    assert len(result["products"]) == 1


def test_products_without_the_vulnerability_lookup_are_refused(tmp_path, world):  # noqa: F811
    with pytest.raises(ValueError, match="--product needs the vulnerability lookup"):
        scan_of(tmp_path, {"lib.jar": LIB}, world, products=("example:lib:1.0",), vulnerabilities=False)


def test_the_command_scans_for_the_products_that_it_is_given(tmp_path, world):  # noqa: F811
    (tmp_path / "lib.jar").write_bytes(LIB)
    main(["scan", str(tmp_path / "lib.jar"), "-o", str(tmp_path / "result"), "--offline", "--db-dir", str(tmp_path / "db"),
          "--cache-dir", str(tmp_path / "cache"), "--product", "example:lib:1.0", "--product", "lonely:solo:1.0"])
    result = json.loads((tmp_path / "result" / "binwitness.json").read_text("utf-8"))
    assert [one["product"] for one in result["products"]] == ["example:lib", "lonely:solo"]


@pytest.mark.parametrize("named, similar", [("lonley:solo:1.0", "lonely:solo"), ("lonely:sollo:1.0", "lonely:solo"),
                                            ("example:library:1.0", "example:")])
def test_a_name_that_nvd_does_not_have_is_refused_with_similar_ones(tmp_path, world, capsys, named, similar):  # noqa: F811
    """"0 vulnerabilities" for a name that was mistyped would be taken for an answer."""
    with pytest.raises(products.UnknownProduct, match=f"has no product {named.rpartition(':')[0]}; similar: .*{similar}"):
        scan_of(tmp_path, {"lib.jar": LIB}, world, products=(named,))
    with pytest.raises(SystemExit) as stopped:
        main(["scan", str(tmp_path / "delivery"), "-o", str(tmp_path / "result"), "--offline", "--db-dir", str(tmp_path / "db"),
              "--cache-dir", str(tmp_path / "cache"), "--product", named])
    assert stopped.value.code == 2 and "similar: " in capsys.readouterr().err and not (tmp_path / "result").exists()


@pytest.mark.parametrize("version, refused", [
    ("9,4,0", True), ("release-9.4.0", True), ("9-4-0", True), ("9_4_0", True), ("9.4,0", True), ("9.4.0 beta", True), ("2024-01-02", True),
    ("9.4.0", False), ("v9.4.0", False), ("9", False), ("9.4.0-rc1", False), ("9.4.0.v20161208", False), ("9.4.0(2a)", False), ("9rc1", False),
    ("1.0.2k", False), ("2.0-beta9", False), ("9.4.0-1", False), ("9.4.0_p1", False)])
def test_a_version_that_cannot_be_put_in_order_is_refused(world, version, refused):  # noqa: F811
    """No number of records would be the wrong answer, and so would be any."""
    if not refused:
        assert products.of_the_store(world, [f"example:lib:{version}"])[0].version == version
        return
    with pytest.raises(ValueError, match=r"cannot be compared .* as 9\.4\.0"):
        products.of_the_store(world, [f"example:lib:{version}"])


@pytest.mark.parametrize("stated, named", [("release_2004-07-07", "release_2006-11-06"), ("m15", "M7"), ("2024-01-02", "2023-11-30")])
def test_a_version_as_nvd_writes_those_of_the_product_is_taken(world, monkeypatch, stated, named):  # noqa: F811
    record = world.nvd_record(world.nvd_ids_of("example", "lib")[0])
    [match] = [m for m in record["matches"] if m["product"] == "lib"][:1]
    monkeypatch.setattr(world, "nvd_record", lambda ident: {**record, "matches": [{**match, "end_excluding": stated}]})
    assert products.of_the_store(world, [f"example:lib:{named}"])[0].version == named
    with pytest.raises(ValueError, match="cannot be compared"):
        products.of_the_store(world, [f"example:lib:x{named}"])


def test_without_the_dataset_no_product_is_looked_up(tmp_path, capsys):
    with pytest.raises(ValueError, match="binwitness db sync nvd"):
        scan_of(tmp_path, {"lib.jar": LIB}, None, products=("example:lib:1.0",))
    for command in (["products", "lib"], ["scan", str(tmp_path), "-o", str(tmp_path / "result"), "--product", "example:lib:1.0"]):
        with pytest.raises(SystemExit):
            main([*command, "--db-dir", str(tmp_path / "nowhere")])
        assert "binwitness db sync nvd" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["scan", str(tmp_path), "-o", str(tmp_path / "result"), "--no-vulns", "--product", "example:lib:1.0"])
    assert "--no-vulns" in capsys.readouterr().err


def test_the_command_lists_the_names(tmp_path, world, capsys):  # noqa: F811
    assert main(["products", "example", "--limit", "1", "--db-dir", str(tmp_path / "db")]) == 0
    out, err = capsys.readouterr()
    assert out.splitlines()[0].split() == ["10", "records", "example:lib"] or "example:" in out.splitlines()[0]
    assert "1 more" in out and "--product example:" in err
    assert main(["products", "no-such-thing", "--db-dir", str(tmp_path / "db")]) == 1
    assert "no product or vendor" in capsys.readouterr().err


# ---- what NVD has of a product ----------------------------------------------------------------------------

@pytest.fixture
def named(tmp_path, world):  # noqa: F811
    """Two products named, one of which is that of a component as well."""
    return scan_of(tmp_path, {"shop.jar": boot(("com.shop", "shop", "3.1"))}, world, products=("example:lib:1.0", "example:appliance:9"))


def test_the_records_that_cover_the_version_are_listed_apart(tmp_path, named, world):  # noqa: F811
    lib, appliance = named["products"]
    found = {entry["id"]: entry for entry in lib["vulnerabilities"]}
    assert (lib["product"], lib["version"], lib["basis"]) == ("example:lib", "1.0", "NVD's version ranges")
    # Not: 0011-0013 and 0005, of other versions. 0006 is of a build for Node.js, which the version does not tell from others.
    assert list(found) == ["CVE-2025-0004", "CVE-2023-0001", "CVE-2025-0006", "CVE-2025-0007", "CVE-2025-0008"]
    assert found["CVE-2025-0004"]["versions"] == ["< 2.0"] and found["CVE-2025-0004"]["flags"] == ["no_first_version"]
    assert found["CVE-2025-0007"]["flags"] == ["no_first_version", "only_together_with_another_product"]
    assert found["CVE-2025-0008"]["flags"] == ["disputed"] and found["CVE-2025-0008"]["versions"] == [">= 1.0, <= 1.0"]
    ref = "pkg:maven/org.example/lib@1.0"
    assert found["CVE-2025-0004"]["also_of"] == {"candidate": [ref]} and found["CVE-2025-0006"]["also_of"] == {}
    assert [entry["id"] for entry in appliance["vulnerabilities"]] == [f"CVE-2024-{n}" for n in ("0011", "0012", "0101", "0102", "0103")]
    without = scan_of(tmp_path, {}, world)
    for key in ("vulnerabilities", "candidates", "components"):
        assert named[key] == without[key]
    assert {k: v for k, v in named["summary"].items() if k != "products"} == {
        k: v for k, v in without["summary"].items() if k != "application"}
    assert "products" not in without and "products" not in without["options"]


def test_a_product_that_no_record_covers_has_nothing_to_be_upgraded_for(world, monkeypatch):  # noqa: F811
    record = world.nvd_record
    [one] = products.look_up(world, [products.parse("lonely:solo:9")], {}, {}, {})
    assert one["vulnerabilities"] and one["upgrade"]
    monkeypatch.setattr(world, "nvd_record", lambda ident: {**record(ident), "matches": [{**match, "version": "0.1"} for match in record(ident)["matches"]]})
    [one] = products.look_up(world, [products.parse("lonely:solo:9")], {}, {}, {})
    assert (one["vulnerabilities"], one["upgrade"]) == ([], None)


def test_the_summary_and_the_table_say_what_a_product_has(tmp_path, named):
    summary = render_summary(named)
    assert ("\nproduct      example:lib 1.0, named by the user: 5 of its 9 NVD records cover this version, not counted above: critical 1, "
            "high 3, low 1, also on a component 4\n             of these: by a range without a first version 4, only together with another product or on a "
            "platform 1, disputed 1\n") in summary
    rows = {row["id"]: row for row in table(named, tmp_path, "vulnerabilities.csv")}
    assert rows["CVE-2025-0004"]["affects"].startswith("example:lib 1.0 (product named by the user; NVD: < 2.0; NVD's range states no first")
    assert rows["CVE-2025-0004"]["affects"].endswith("; also a candidate of pkg:maven/org.example/lib@1.0)")
    assert rows["CVE-2025-0004"]["severity"] == "CRITICAL" and rows["CVE-2024-0101"]["affects"].startswith("example:appliance 9")
    components = {row["name"]: row for row in table(named, tmp_path, "components.csv")}
    assert not any(name.startswith("example:") for name in components)


def test_a_cve_that_is_a_finding_of_a_component_already_stays_one_row(tmp_path, world):  # noqa: F811
    vulnerable = make_jar("org.example", "lib", "0.4", extra={"org/example/Lib.class": make_class("org/example/Lib")})
    result = scan_of(tmp_path, {"lib-0.4.jar": vulnerable}, world, products=("example:lib:0.4",))
    [one] = result["products"]
    ref = "pkg:maven/org.example/lib@0.4"
    found = {entry["id"]: entry["also_of"] for entry in one["vulnerabilities"]}
    assert found["CVE-2024-0011"] == {"finding": [ref]}
    rows = [row for row in table(result, tmp_path, "vulnerabilities.csv") if "CVE-2024-0011" in (row["id"], row["aliases"])]
    assert len(rows) == 1 and "example:lib 0.4 (product named by the user" in rows[0]["affects"] and "org.example" in rows[0]["affects"]
    assert result["summary"]["products"][0]["also_on_components"] == len(found) - 1     # not the one for Node.js
    # A finding under another advisory's id is the same by its alias.
    [finding] = [entry for entry in result["vulnerabilities"].values() if "CVE-2024-0011" in (entry["id"], *entry["aliases"])]
    finding.update(id="GHSA-l1", aliases=["CVE-2024-0011"])
    assert [row["id"] for row in table(result, tmp_path, "vulnerabilities.csv") if "CVE-2024-0011" in (row["id"], row["aliases"])] == ["GHSA-l1"]
    [again] = products.look_up(world, [products.parse("example:lib:0.4")], {}, {"GHSA-l1": finding}, {})
    assert {entry["id"]: entry["also_of"] for entry in again["vulnerabilities"]}["CVE-2024-0011"] == {"finding": [ref]}


def test_records_that_state_no_version_are_counted(tmp_path, world, monkeypatch):  # noqa: F811
    record = world.nvd_record
    monkeypatch.setattr(world, "nvd_record", lambda ident: {**record(ident), "matches": [
        {**match, "version": "-"} for match in record(ident)["matches"]]} if ident == "CVE-2025-0402" else record(ident))
    [one] = products.look_up(world, [products.parse("lonely:solo:9")], {}, {}, {})
    assert [entry["id"] for entry in one["vulnerabilities"]] == ["CVE-2024-0301"] and one["records_without_version"] == ["CVE-2025-0402"]
    result = {"summary": {"products": products.summarize([one])}, "products": [one], "options": {}}
    from binwitness.output import _product_lines
    assert _product_lines(result)[0] == ("product      lonely:solo 9, named by the user: 1 of its 3 NVD records covers this version, "
                                         "not counted above: high 1; 1 more state no version")


def test_a_record_with_one_range_for_the_product_alone_is_not_flagged_as_only_with_another(world, monkeypatch):  # noqa: F811
    record = world.nvd_record
    alone = record("CVE-2025-0004")["matches"]
    monkeypatch.setattr(world, "nvd_record", lambda ident: {**record(ident), "matches": record(ident)["matches"] + alone}
                        if ident == "CVE-2025-0007" else record(ident))
    [one] = products.look_up(world, [products.parse("example:lib:1.0")], {}, {}, {})
    [entry] = [entry for entry in one["vulnerabilities"] if entry["id"] == "CVE-2025-0007"]
    assert len(entry["versions"]) == 2 and "only_together_with_another_product" not in entry["flags"]


def test_a_colon_belongs_to_the_part_of_the_name_that_it_is_written_in(tmp_path, world, monkeypatch):  # noqa: F811
    """``acme`` has a ``cloud:suite``; an ``acme:cloud`` with a ``suite`` is nobody, and not without vulnerabilities."""
    ids = world.nvd_ids_of("lonely", "solo")
    monkeypatch.setattr(world, "nvd_products", lambda: [("acme", "cloud:suite", len(ids))])
    monkeypatch.setattr(world, "nvd_ids_of", lambda vendor, product: ids if (vendor, product) == ("acme", "cloud:suite") else [])
    record = world.nvd_record
    monkeypatch.setattr(world, "nvd_record", lambda ident: {**record(ident), "matches": [
        {**match, "vendor": "acme", "product": "cloud:suite"} for match in record(ident)["matches"]]})
    with pytest.raises(products.UnknownProduct, match=r"no product acme\\:cloud:suite; similar: acme:cloud\\:suite"):
        products.of_the_store(world, [r"acme\:cloud:suite:9"])
    [one] = products.look_up(world, products.of_the_store(world, [r"acme:cloud\:suite:9"]), {}, {}, {})
    assert one["product"] == r"acme:cloud\:suite" and [entry["id"] for entry in one["vulnerabilities"]]


# ---- over MCP -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("access", ["full", "masked"])
def test_a_named_product_is_shown_over_mcp(tmp_path, named, access):
    service, scan_id = opened(tmp_path, named, code_access=access)
    shown = service.overview(scan_id)["products"][0]
    assert (shown["product"], shown["total"], shown["named_by"]) == ("example:lib", 5, "the user")
    assert shown["ids"][0] == "CVE-2025-0004" == shown["worst"][0]["id"] and shown["worst"][0]["description"] == "A flaw in CVE-2025-0004."
    assert shown["flagged"]["disputed"] == {"count": 1, "meaning": "the CVE is disputed"}
    opened_one = service.get_vulnerability(scan_id, "cve-2024-0101")
    assert opened_one["products_named_by_the_user"][0]["product"] == "example:appliance"
    assert opened_one["vulnerability"]["description"] == "A flaw in CVE-2024-0101." and "record_review" in opened_one["note"]
    json.dumps(opened_one)


def test_the_component_that_a_record_is_of_as_well_is_masked_as_anywhere_else(tmp_path, world):  # noqa: F811
    named = scan_of(tmp_path, {"shop.war": make_zip({**OWN, "WEB-INF/lib/lib-1.0.jar": LIB, **of_pom("com.mercury", "mercury-secret", "3.1")})}, world,
                    products=("example:lib:1.0",))
    private = "pkg:maven/com.mercury/mercury-secret@3.1"
    assert private in {item["purl"] for item in named["components"]}
    [entry] = [entry for entry in named["products"][0]["vulnerabilities"] if entry["id"] == "CVE-2025-0004"]
    entry["also_of"]["candidate"].append(private)
    service, scan_id = opened(tmp_path, named, code_access="masked")
    masked = {item["purl"] for item in service.list_components(scan_id)["components"]}
    for shown in (service.overview(scan_id)["products"][0]["worst"][0], service.get_vulnerability(scan_id, entry["id"])["products_named_by_the_user"][0]):
        assert "mercury" not in json.dumps(shown) and shown["versions"] == ["< 2.0"]
        assert len(shown["also_of"]["candidate"]) == 2 and masked.issuperset(shown["also_of"]["candidate"])


def test_what_nvd_says_of_a_product_is_not_masked(tmp_path, world):  # noqa: F811
    """A word of it may be the name of something that the application has."""
    named = scan_of(tmp_path, {"shop.war": make_zip({**OWN, "WEB-INF/lib/lib-1.0.jar": LIB, **of_pom("com.mercury", "gateway-secret", "3.1")})},
                    world, products=("example:lib:1.0",))
    [entry] = [entry for entry in named["products"][0]["vulnerabilities"] if entry["id"] == "CVE-2025-0004"]
    entry["description"] = "The gateway-secret of com.mercury is written to a log."
    service, scan_id = opened(tmp_path, named, code_access="masked")
    assert service.overview(scan_id)["products"][0]["worst"][0]["description"] == entry["description"]
    assert service.get_vulnerability(scan_id, entry["id"])["vulnerability"]["description"] == entry["description"]
    assert "mercury" not in json.dumps(service.list_components(scan_id))


def test_how_many_ids_are_not_shown_is_said(tmp_path, named, monkeypatch):
    monkeypatch.setattr("binwitness.mcp_server.IDS_SHOWN", 2)
    service, scan_id = opened(tmp_path, named)
    shown = service.overview(scan_id)["products"][0]
    assert len(shown["ids"]) == 2 and shown["ids_not_shown"] == 3


def test_a_finding_says_that_it_is_of_a_named_product_too(tmp_path, world):  # noqa: F811
    vulnerable = make_jar("org.example", "lib", "0.4", extra={"org/example/Lib.class": make_class("org/example/Lib")})
    service, scan_id = opened(tmp_path, scan_of(tmp_path, {"lib-0.4.jar": vulnerable}, world, products=("example:lib:0.4",)))
    shown = service.get_vulnerability(scan_id, "GHSA-l1")
    assert shown["products_named_by_the_user"][0]["versions"] == ["< 0.5"] and "affects" in shown


def test_the_product_that_a_finding_is_of_as_well_is_not_masked(tmp_path, world):  # noqa: F811
    """What the user named may be called like something that the application has."""
    vulnerable = make_jar("org.example", "lib", "0.4", extra={"org/example/Lib.class": make_class("org/example/Lib")})
    named = scan_of(tmp_path, {"shop.war": make_zip({**OWN, "WEB-INF/lib/lib-0.4.jar": vulnerable, **of_pom("com.mercury", "mercury-secret", "3.1")})},
                    world, products=("example:lib:0.4",))
    named["products"][0]["product"] = "com.mercury:mercury-secret"
    service, scan_id = opened(tmp_path, named, code_access="masked")
    assert service.get_vulnerability(scan_id, "GHSA-l1")["products_named_by_the_user"][0]["product"] == "com.mercury:mercury-secret"


def test_a_review_of_a_named_products_cve_is_refused_with_the_reason(tmp_path, named):
    service, scan_id = opened(tmp_path, named)
    with pytest.raises(Refused, match="not a component"):
        service.record_review(scan_id, ["CVE-2024-0101"], "example:appliance", "input", "yes", "because", [])


def test_start_scan_takes_products_and_refuses_an_unknown_one(tmp_path, world):  # noqa: F811
    from test_mcp import Launcher

    launched = Launcher()
    (tmp_path / "in").mkdir()
    service = Service(Config(roots=(tmp_path / "in",), results=tmp_path / "results", lookup="local", db_dir=tmp_path / "db"),
                      net=Net(cache_dir=tmp_path / "cache", offline=True, transport=never), launch=launched)
    service.start_scan([str(tmp_path / "in")], named_products=["example:lib:1.0"])
    assert "--product=example:lib:1.0" in launched.calls[0][0]
    with pytest.raises(Refused, match="similar: example:lib"):
        service.start_scan([str(tmp_path / "in")], named_products=["exmple:lib:1.0"])
    with pytest.raises(Refused, match="without the vulnerability lookup"):
        service.start_scan([str(tmp_path / "in")], vulnerabilities=False, named_products=["example:lib:1.0"])
    assert len(launched.calls) == 1


# ---- between two scans ----------------------------------------------------------------------------------------

def compared(tmp_path, world, old, new):  # noqa: F811
    scans = [scan_of(tmp_path, {"lib.jar": LIB}, world, products=tuple(names)) for names in (old, new)]
    found = comparison.compare_results(*scans)
    comparison.write(found, tmp_path / "compared")
    rows = list(csv.DictReader(io.StringIO((tmp_path / "compared" / "comparison.csv").read_text("utf-8-sig"))))
    return found, comparison.render(found), [row for row in rows if row["ecosystem"] == products.NAMED_BY_THE_USER]


def test_a_named_product_is_compared_apart_from_the_findings(tmp_path, world):  # noqa: F811
    found, told, rows = compared(tmp_path, world, ["example:lib:0.4"], ["example:lib:1.0"])
    plain, _, _ = compared(tmp_path, world, [], [])
    assert found["summary"] == plain["summary"] and "products" not in plain
    [one] = found["products"]
    assert one["compared"] and one["summary"] == {status: sum(row["status"] == status for row in rows) for status in one["summary"]}
    states = {row["id"]: (row["status"], row["reason"]) for row in one["vulnerabilities"]}
    assert states["CVE-2024-0011"] == ("fixed", "version-changed") and states["CVE-2025-0008"] == ("new", "version-changed")
    assert states["CVE-2025-0004"] == ("remaining", "still-affected-at-new-version")
    assert "\nproduct      example:lib 0.4 -> 1.0, product named by the user, not counted above: fixed 3, remaining 4, new 1\n" in told


@pytest.mark.parametrize("before, now, published, expected", [
    # The versions named, and those of them that the record is of.
    (("1.0", "1.0"), ("1.0 2.0", ""), "2025", ("no-longer-reported", "advisory-data-changed")),
    (("1.0 2.0", "1.0"), ("2.0", ""), "2025", ("fixed", "version-changed")),
    (("1.0 2.0", "1.0 2.0"), ("2.0 3.0", "2.0"), "2025", ("remaining", "same-version")),
    (("1.0", "1.0"), ("2.0", "2.0"), "2025", ("remaining", "still-affected-at-new-version")),
    (("1.0", ""), ("1.0 2.0", "2.0"), "2025", ("new", "version-changed")),
    (("1.0", ""), ("1.0 2.0", "1.0"), "2025", ("new", "advisory-data-changed")),
    (("1.0", ""), ("1.0 2.0", "1.0"), "2999", ("new", "published-since"))])
def test_what_became_of_a_record_is_told_by_the_versions_that_it_is_of(tmp_path, world, before, now, published, expected):  # noqa: F811
    scans = []
    for named, affected in (before, now):
        result = scan_of(tmp_path, {"lib.jar": LIB}, world, products=tuple(f"example:lib:{version}" for version in named.split()))
        entry = result["products"][0]["vulnerabilities"][0] | {"id": "CVE-2025-9999", "published": f"{published}-01-01T00:00:00Z"}
        for one in result["products"]:
            one["vulnerabilities"] = [entry] if one["version"] in affected.split() else []
        scans.append(result)
    [one] = comparison.compare_results(*scans)["products"]
    [row] = one["vulnerabilities"]
    assert (row["status"], row["reason"]) == expected


def test_what_a_record_says_is_told_as_the_new_scan_has_it(tmp_path, world):  # noqa: F811
    old, new = (scan_of(tmp_path, {"lib.jar": LIB}, world, products=("example:lib:1.0",)) for _ in range(2))
    for result, severity in ((old, "HIGH"), (new, "LOW")):
        next(e for e in result["products"][0]["vulnerabilities"] if e["id"] == "CVE-2025-0004")["severity"] = severity
    [one] = comparison.compare_results(old, new)["products"]
    assert {row["id"]: row["severity"] for row in one["vulnerabilities"]}["CVE-2025-0004"] == "LOW"


def test_a_product_named_in_one_scan_only_is_not_compared(tmp_path, world):  # noqa: F811
    found, told, rows = compared(tmp_path, world, [], ["example:lib:1.0"])
    assert found["products"] == [{"product": "example:lib", "old_versions": [], "new_versions": ["1.0"], "compared": False,
                                  "why": "named in the new scan only"}] and not rows
    assert "product      example:lib 1.0: named in the new scan only, so not compared" in told
