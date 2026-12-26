"""Searches of the code store: what is found, what an answer says it did not read, and what each access level is told."""
import hashlib
import io
import json
import re
import shutil
import warnings
import zipfile

import pytest

from binwitness import classfile, codesearch, codestore, masking, mcp_server, reviews
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip

PURL = "pkg:maven/org.vulnlib/vulnlib@1.0.0"
CVE = "CVE-2099-4321"
LIBRARY = {
    "org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse", "parse(I)V", "static create", "close")),
    "org/vulnlib/StrictParser.class": make_class("org/vulnlib/StrictParser", "org/vulnlib/Parser", strings=("strict-mode",)),
    "org/vulnlib/Source.class": make_class("org/vulnlib/Source", interface=True, declares=("abstract read",)),
    "org/vulnlib/FileSource.class": make_class("org/vulnlib/FileSource", interfaces=("org/vulnlib/Source",), declares=("read",)),
    "org/vulnlib/defaults.properties": "vulnlib.depth=5\n",
}
OTHER = {"org/otherlib/Bridge.class": make_class("org/otherlib/Bridge", virtual=(("org/vulnlib/StrictParser", "parse"),))}
APPLICATION = {
    "com/acme/web/Entry.class": make_class("com/acme/web/Entry", virtual=(("org/vulnlib/StrictParser", "parse"),), main=True),
    "com/acme/web/Entry$Row.class": make_class("com/acme/web/Entry$Row"),
    # On no chain: below full access it is not said that this is there, only which jar it is in.
    "com/acme/hidden/NightJob.class": make_class(
        "com/acme/hidden/NightJob", interface_calls=(("org/vulnlib/Source", "read"),), declares=("sweepLedger",),
        strings=("jdbc:acme:ledger", "org.vulnlib.StrictParser")),
    "com/acme/hidden/AcmeParser.class": make_class("com/acme/hidden/AcmeParser", "org/vulnlib/Parser", declares=("parse",)),
    "com/acme/hidden/Feeder.class": make_class("com/acme/hidden/Feeder", virtual=(("com/acme/hidden/AcmeParser", "parse"),)),
    "com/acme/hidden/Stranger.class": make_class("com/acme/hidden/Stranger", virtual=(("net/gone/Reader", "close"),)),
}
# A library built into the application's own jar.
MERGED = {"org/mergedlib/Tool.class": make_class("org/mergedlib/Tool", virtual=(("org/vulnlib/Parser", "parse"),))}
SETTINGS = "server.port=8080\nacme.ledger.secret=hunter2pass\nspring.jackson.default-property-inclusion=non_null\n"


def _scan(tmp_path, delivery: dict, second_advisory: str = "", **options):
    tmp_path.mkdir(exist_ok=True)
    vulnlib = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra=LIBRARY)
    otherlib = make_jar("org.otherlib", "otherlib", "2.0.0", extra=OTHER)
    routes = {
        f"/{path}.jar.sha1": f"{hashlib.sha1(data).hexdigest()}  x.jar".encode()
        for path, data in (("org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0", vulnlib), ("org/otherlib/otherlib/2.0.0/otherlib-2.0.0", otherlib))}
    advisory = {
        "id": "GHSA-srch-0001", "aliases": [CVE], "summary": "Flaw in org.vulnlib.StrictParser", "details": "Flaw in org.vulnlib.StrictParser",
        "affected": [{"package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}],
        "references": [], "database_specific": {"severity": "HIGH"}}
    advisories = {advisory["id"]: advisory}
    if second_advisory:
        advisories["GHSA-srch-0002"] = {**advisory, "id": "GHSA-srch-0002", "aliases": [second_advisory],
                                        "summary": "Another flaw", "details": "Another flaw"}
    transport = ScriptedTransport({
        **routes, "solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
        "api.osv.dev/v1/querybatch": lambda method, url, body: {"results": [
            {"vulns": [{"id": name} for name in advisories] if (q.get("package") or {}).get("name") == "org.vulnlib:vulnlib" else []}
            for q in json.loads(body)["queries"]]},
        **{f"api.osv.dev/v1/vulns/{name}": record for name, record in advisories.items()}})
    path = tmp_path / "shop-1.0.zip"
    path.write_bytes(make_zip({"shop/lib/vulnlib-1.0.0.jar": vulnlib, "shop/lib/otherlib-2.0.0.jar": otherlib, **delivery}))
    out = tmp_path / "out"
    result = scan([path], Net(cache_dir=tmp_path / "cache", transport=transport),
                  Options(scan_js=False, licenses=False, upgrades=False, keep_code=True, **options), log=lambda _: None,
                  code_dir=out / "code")
    write_all(result, out)
    return out


def _delivery(**changed):
    return {"shop/lib/shop-app-1.0.jar": make_jar(extra={**APPLICATION, "application.properties": SETTINGS}),
            "shop/conf/shop.yml": "server:\n  port: 9090\nacme:\n  ledger:\n    pin: 4711\n",
            "shop/conf/logback.xml": "<configuration><root level='INFO'/></configuration>",
            "shop/bin/start.sh": "java -cp lib/* com.acme.web.Entry\n", **changed}


@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    return _scan(tmp_path_factory.mktemp("shop"), _delivery())


def _server(out, tmp_path, access):
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access=access),
                      net=Net(cache_dir=tmp_path / "srv", transport=ScriptedTransport({}), offline=True))
    scan_id = service.open_result(str(out))["scan_id"]
    return service, scan_id


@pytest.fixture
def full(shop, tmp_path):
    service, scan_id = _server(shop, tmp_path, "full")
    return lambda kind, query, **more: service.search_code(scan_id, kind, query, **more)


@pytest.fixture
def masked(shop, tmp_path):
    service, scan_id = _server(shop, tmp_path, "masked")
    return lambda kind, query, **more: service.search_code(scan_id, kind, query, **more)


def _classes(answer):
    return {hit["class"] for hit in answer["hits"]}


def test_calls_are_found_through_what_a_class_extends_and_implements(full):
    answer = full("call", "org.vulnlib.Parser.parse")
    through = {hit["class"]: (hit["through"], hit.get("overridden_in")) for hit in answer["hits"]}
    assert through == {"com.acme.web.Entry": ("subtype", None),
                       "com.acme.hidden.Feeder": ("subtype", "com.acme.hidden.AcmeParser")}
    assert answer["found"] and answer["searched"]["classes"] == len(APPLICATION)
    assert all(hit["at"] > 0 and hit["method"] for hit in answer["hits"])
    # Through the interface it implements: which class the call runs is not in the call.
    implemented = full("call", "org.vulnlib.FileSource.read")
    assert [(hit["class"], hit["through"]) for hit in implemented["hits"]] == [("com.acme.hidden.NightJob", "supertype")]
    # A static method and a constructor are not called through a supertype.
    assert not full("call", "org.vulnlib.StrictParser.<init>")["found"]


def test_a_descriptor_narrows_and_a_wrong_name_gets_the_right_ones(full):
    assert not full("call", "org.vulnlib.Parser.parse(I)V")["found"]
    with pytest.raises(Refused, match=r"no method prase.*close, create, parse"):
        full("call", "org.vulnlib.Parser.prase")
    with pytest.raises(Refused, match=r"no descriptor \(J\)V.*\(I\)V"):
        full("call", "org.vulnlib.Parser.parse(J)V")
    with pytest.raises(Refused, match="class.method"):
        full("call", "parse")


def test_a_call_on_a_class_whose_supertypes_are_not_known_leaves_the_answer_open(full):
    """net.gone.Reader is not in the delivery: it may extend the class that is asked about."""
    answer = full("call", "org.vulnlib.Parser.close")
    assert not answer["found"] and not answer["complete"]
    assert answer["may_be_related"]["classes"] == "net.gone.Reader"
    assert full("call", "org.vulnlib.Parser.create")["complete"]


def test_types_strings_classes_files_and_configuration(full):
    kinds = {hit["class"]: hit["as"] for hit in full("type", "org.vulnlib.StrictParser")["hits"]}
    assert set(kinds) == {"com.acme.web.Entry", "com.acme.hidden.NightJob"} and "string" in kinds["com.acme.hidden.NightJob"]
    assert [hit["text"] for hit in full("string", "ACME:ledger")["hits"]] == ["jdbc:acme:ledger"]
    names = full("class", "Parser")["hits"]
    assert names[0]["class"] == "org.vulnlib.Parser" and {"com.acme.hidden.AcmeParser"} < {hit["class"] for hit in names}
    assert {hit["file"] for hit in full("file", "application.properties")["hits"]} == {"application.properties"}
    lines = full("config", "server.port")["hits"]
    assert {(hit["resource"].rpartition("/")[2], hit["line"]) for hit in lines} == {("application.properties", 1), ("shop.yml", 2)}
    # Spring reads maxHttpSize and max-http-size as one name.
    assert full("config", "defaultPropertyInclusion")["hits"][0]["line"] == 3
    assert not full("config", "no.such.setting")["found"] and full("config", "no.such.setting")["complete"]


def test_the_libraries_are_searched_when_they_are_named(full):
    own = full("call", "org.vulnlib.StrictParser.parse")
    assert "org.otherlib.Bridge" not in _classes(own) and any("libraries" in note for note in own["notes"])
    assert _classes(full("call", "org.vulnlib.StrictParser.parse", unit="libraries")) == {"org.otherlib.Bridge"}
    for name in ("otherlib-2.0.0.jar", "org.otherlib:otherlib", "pkg:maven/org.otherlib/otherlib@2.0.0"):
        assert _classes(full("call", "org.vulnlib.StrictParser.parse", unit=name)) == {"org.otherlib.Bridge"}
    assert full("string", "strict-mode", unit="libraries")["hits"][0]["class"] == "org.vulnlib.StrictParser"
    with pytest.raises(Refused, match="unit is not one"):
        full("call", "org.vulnlib.Parser.parse", unit="nolib")


def test_below_full_access_a_search_takes_public_names_only_and_tells_no_place_outside_a_chain(masked, shop):
    masker = codestore.CodeStore.open(shop).masker
    answer = masked("call", "org.vulnlib.Parser.parse")
    assert _classes(answer) == {masker.mask_class("com/acme/web/Entry", dotted=True)}
    assert answer["found"] and answer["hits_not_shown"]["units"] == [masker.scrub_text("shop-app-1.0.jar")]
    assert answer["total_shown"] == len(answer["hits"]) == 1 and "total" not in answer
    assert not {"Feeder", "AcmeParser", "acme"} & set(re.findall(r"\w+", json.dumps(answer)))
    hidden = masked("call", "org.vulnlib.Source.read")
    # "total: 0" was read as nothing found.
    assert hidden["found"] and hidden["hits"] == [] and "total" not in hidden and hidden["hits_not_shown"]["units"]
    configured = masked("config", "ledger")
    assert not configured["found"] and not configured["complete"]
    assert "hunter2pass" not in json.dumps(masked("config", "server.port"))
    for kind, query in (("string", "jdbc"), ("file", "shop.yml"), ("class", "x")):
        if kind != "class":
            with pytest.raises(Refused):
                masked(kind, query)


GUESSES = [
    ("com.acme.hidden.NightJob", "com.acme.hidden.NightJab"), ("com.acme.web.Entry", "com.acme.web.Entri"),
    ("com.acme.hidden.NightJob.sweepLedger", "com.acme.hidden.NightJab.sweepLodger"),
    ("com.acme.web.Entry$Row", "com.acme.web.Entry$Raw"), ("shop-app-1.0.jar", "shop-app-1.1.jar"),
    ("NightJob", "NightJab"), ("sweepLedger", "sweepLodger"), ("hunter2pass", "hunter3pass"), ("shop.yml", "shap.yml"),
    ("acme.ledger.secret", "acme.lodger.secret"), ("jdbc:acme:ledger", "jdbc:acme:lodger"), ("org.mergedlib.Tool", "org.mergedlib.Taol"),
    ("java.util.List.sweepLedger", "java.util.List.sweepLodger"),
    ("org.vulnlib.Parser.sweepLedger", "org.vulnlib.Parser.sweepLodger"),
    # Below a package of the application and below none, and no class in either.
    ("com.acme.web.Nope", "com.acne.web.Nope"), ("com.acme.web", "com.acne.web"), ("com/acme/web/Nope.class", "com/acne/web/Nope.class"),
    # Folders of the delivery.
    ("shop/lib", "shap/lib"), ("shop-1.0.zip!/shop/conf", "shop-1.0.zip!/shap/conf"),
    ("shop-app", "shap-app"), ("(Lcom/acme/web/Entry;)V", "(Lcom/acme/web/Entri;)V"), ("COM.ACME.WEB.ENTRY", "COM.ACME.WEB.ENTRI"),
]


def _without(text, guess):
    """The answer without what was asked: the whole of it, and its owner and its last part, which are looked up apart."""
    owner, _, last = guess.rpartition(".")
    for part in (guess, guess.replace(".", "/"), guess.replace("/", "."), owner, owner.replace("/", "."), last):
        if len(part) > 3:
            text = re.sub(rf"(?<!\w){re.escape(part)}(?!\w)", "?", text)
    return text


# At library access the chain of a finding names its classes and their jar as they are: nothing is left to guess there.
@pytest.mark.parametrize("access, right, wrong", [
    *(("masked", *guess) for guess in GUESSES),
    *(("library", *guess) for guess in GUESSES if guess[0] not in ("com.acme.web.Entry", "shop-app"))])
def test_a_guess_that_is_right_gets_the_answer_of_one_that_is_wrong(tmp_path_factory, merged_shop, tmp_path, access, right, wrong):
    service, scan_id = _server(merged_shop, tmp_path, access)

    def ask(call, guess):
        try:
            return _without(json.dumps(call(guess), sort_keys=True), guess)
        except Refused as refusal:
            return "refused: " + _without(str(refusal), guess)

    review = lambda item: service.record_review(scan_id, CVE, PURL, "call", "yes", "a note", [item])  # noqa: E731
    calls = [
        *(lambda guess, kind=kind: service.search_code(scan_id, kind, guess) for kind in codesearch.KINDS),
        *(lambda guess, kind=kind: service.search_code(scan_id, kind, guess, unit="libraries") for kind in codesearch.KINDS),
        lambda guess: service.search_code(scan_id, "type", "org.vulnlib.Parser", unit=guess),
        lambda guess: service.get_class(scan_id, guess), lambda guess: service.get_class(scan_id, "org.vulnlib.Parser", unit=guess),
        lambda guess: service.get_method(scan_id, guess, "run"), lambda guess: service.get_method(scan_id, "org.vulnlib.Parser", guess),
        lambda guess: service.get_method(scan_id, *guess.rpartition(".")[::2]),
        lambda guess: service.read_resource(scan_id, guess),
        *(lambda guess, kind=kind: review({"search": {"kind": kind, "query": guess}, "found": True}) for kind in codesearch.KINDS),
        lambda guess: review({"search": {"kind": "type", "query": "org.vulnlib.Parser", "unit": guess}, "found": True}),
        lambda guess: review({"class": guess, "method": "run"}), lambda guess: review({"resource": guess, "line": 1}),
        lambda guess: review({"class": "org.vulnlib.Parser", "method": "parse", "descriptor": "()V", "unit": guess}),
        lambda guess: review({"class": "org.vulnlib.Parser", "method": "parse", "descriptor": guess}),
        lambda guess: service.get_method(scan_id, "org.vulnlib.Parser", "parse", guess),
        lambda guess: service.get_component(scan_id, guess), lambda guess: service.get_vulnerability(scan_id, guess),
        lambda guess: service.list_components(scan_id, text=guess), lambda guess: service.list_candidates(scan_id, text=guess),
        lambda guess: service.review_queue(scan_id, text=guess), lambda guess: service.list_reviews(scan_id, component=guess),
        lambda guess: service.list_reviews(scan_id, vuln_id=guess), lambda guess: service.get_chain(scan_id, CVE, guess),
        lambda guess: service.record_review(scan_id, CVE, guess, "call", "yes", "a note", [{"flag": "x"}]),
    ]
    for number, call in enumerate(calls):
        assert ask(call, right) == ask(call, wrong), number


@pytest.fixture(scope="module")
def merged_shop(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("merged")
    return _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar("com.acme", "shop-app", "1.0", extra={
        **APPLICATION, **MERGED, "application.properties": SETTINGS,
        "META-INF/maven/org.mergedlib/mergedlib/pom.properties": "groupId=org.mergedlib\nartifactId=mergedlib\nversion=3.0\n"})}))


def test_what_is_merged_into_the_application_s_jar_is_searched_at_full_access_only(merged_shop, tmp_path):
    service, scan_id = _server(merged_shop, tmp_path, "full")
    found = service.search_code(scan_id, "call", "org.vulnlib.Parser.parse", unit="libraries")
    assert {hit["class"] for hit in found["hits"]} >= {"org.mergedlib.Tool", "org.otherlib.Bridge"}
    assert not {"com.acme.web.Entry", "com.acme.hidden.Feeder"} & _classes(found)
    service, scan_id = _server(merged_shop, tmp_path / "masked", "masked")
    assert "mergedlib.Tool" not in json.dumps(service.search_code(scan_id, "call", "org.vulnlib.Parser.parse", unit="libraries"))


def test_what_the_store_lacks_is_named_and_the_answer_is_not_complete(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "JARS_MAX", 1)
    out = _scan(tmp_path, _delivery())
    service, scan_id = _server(out, tmp_path, "full")
    answer = service.search_code(scan_id, "call", "org.vulnlib.Parser.parse", unit="org.otherlib:otherlib")
    assert not answer["found"] and not answer["complete"] and any("MiB" in left["why"] for left in answer["not_searched"])
    assert service.search_code(scan_id, "type", "org.vulnlib.Parser")["found"]


def test_the_limit_on_what_the_jars_unpack_to(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "JARS_UNPACKED_MAX", 1)
    store = codestore.CodeStore.open(_scan(tmp_path, _delivery()))
    assert not store.whole_jars and {left["kind"] for left in store.left_out} == {"jar"}
    # What findings are about is held all the same.
    assert store.units_holding("org/vulnlib/StrictParser")


def test_a_class_too_large_and_one_that_does_not_parse_are_named(tmp_path, monkeypatch):
    broken = {**APPLICATION, "com/acme/web/Broken.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00"}
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra=broken)}))
    service, scan_id = _server(out, tmp_path, "full")
    answer = service.search_code(scan_id, "string", "never there")
    assert not answer["found"] and not answer["complete"]
    assert answer["not_searched"][0]["unit"] == "shop-app-1.0.jar"


def test_a_search_that_runs_out_of_time_says_so(shop):
    answer = codesearch.search(codestore.CodeStore.open(shop), "string", "never there", seconds=0)
    assert not answer.found and not answer.complete and any("time limit" in why for _, why in answer.gaps)


def test_a_store_of_an_older_version_opens_and_is_never_complete(shop, tmp_path):
    old = tmp_path / "old"
    shutil.copytree(shop, old)
    index = json.loads((old / "code/index.json").read_text())
    index["format"] = 2
    for key in ("jars", "left_out"):
        del index[key]
    index["units"] = {uid: {k: v for k, v in unit.items() if k != "class_files"} for uid, unit in index["units"].items() if unit["kind"] != "config"}
    index["resources"] = {k: v for k, v in index["resources"].items() if v["unit"] in index["units"]}
    (old / "code/index.json").write_text(json.dumps(index))
    (old / "code/files.json").unlink()
    shutil.rmtree(old / "code/jars")
    service, scan_id = _server(old, tmp_path, "full")
    answer = service.search_code(scan_id, "call", "org.vulnlib.Parser.parse")
    assert answer["found"] and not answer["complete"] and "older version" in answer["not_searched"][0]["why"]
    assert service.get_class(scan_id, "com.acme.web.Entry")["methods"]
    with pytest.raises(Refused, match="not complete"):
        service.record_review(scan_id, CVE, PURL, "call", "no", "nothing", [
            {"search": {"kind": "call", "query": "org.vulnlib.Parser.create"}, "found": False}])


def test_a_search_is_evidence_that_is_made_again(shop, tmp_path):
    import shutil
    out = tmp_path / "copy"
    shutil.copytree(shop, out)
    service, scan_id = _server(out, tmp_path, "full")

    def record(verdict, *evidence):
        return service.record_review(scan_id, CVE, PURL, "call", verdict, "as the evidence shows", list(evidence))["review"]

    nothing = {"search": {"kind": "call", "query": "org.vulnlib.Parser.create"}, "found": False}
    flaw = {"record": "GHSA-srch-0001", "text": "Flaw in org.vulnlib.StrictParser"}
    saved = record("yes", {"search": {"kind": "call", "query": "org.vulnlib.Parser.parse"}, "found": True})
    assert saved["evidence"][0]["classes"] == len(APPLICATION) and saved["evidence"][0]["version"] == codesearch.VERSION
    with pytest.raises(Refused, match="finds something"):
        record("no", {**nothing, "search": {"kind": "call", "query": "org.vulnlib.Parser.parse"}}, flaw)
    with pytest.raises(Refused, match="finds nothing"):
        record("yes", {**nothing, "found": True})
    with pytest.raises(Refused, match="not complete"):
        record("no", {**nothing, "search": {"kind": "call", "query": "org.vulnlib.Parser.close"}}, flaw)
    with pytest.raises(Refused, match="not that it is what the flaw needs"):
        record("no", nothing)
    with pytest.raises(Refused, match="kind, query"):
        record("no", {"search": {"kind": "call"}, "found": False}, flaw)
    assert "reflection" in record("no", nothing, flaw)["caution"]

    # Asked at full access it may be of private names: a masked server says no more than its kind.
    record("yes", {"search": {"kind": "string", "query": "jdbc:acme:ledger"}, "found": True})
    below, below_id = _server(out, tmp_path / "masked", "masked")
    shown = json.dumps(below.list_reviews(below_id))
    assert "ledger" not in shown and "asked at a higher access" in shown


def test_evidence_from_a_class_with_differing_copies_names_the_copy(tmp_path):
    changed = {"org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse", "patched"))}
    out = _scan(tmp_path, _delivery(**{"shop/lib/patches.jar": make_jar(extra={**changed, "com/acme/web/Patch.class": make_class("com/acme/web/Patch")})}))
    service, scan_id = _server(out, tmp_path, "full")
    shown = service.get_class(scan_id, "org.vulnlib.Parser", unit="vulnlib-1.0.0.jar")
    assert "patched" not in json.dumps(shown["methods"])
    assert service.get_class(scan_id, "org.vulnlib.Parser")["other_copies"]
    assert "patched" in json.dumps(service.get_class(scan_id, "org.vulnlib.Parser", unit="patches.jar")["methods"])
    item = {"class": "org.vulnlib.Parser", "method": "parse", "descriptor": "()V"}
    with pytest.raises(Refused, match="cite one of them as unit"):
        service.record_review(scan_id, CVE, PURL, "call", "yes", "a note", [item])
    saved = service.record_review(scan_id, CVE, PURL, "call", "yes", "a note", [{**item, "unit": "patches.jar"}])["review"]
    assert saved["evidence"][0]["unit"] == "patches.jar"


def test_our_own_sentences_are_not_masked_whatever_an_application_calls_its_methods(tmp_path):
    """An application whose methods are called ``commit``, ``request`` and ``classes`` had these masked in every refusal."""
    import ast
    from pathlib import Path
    raised, words = {"Refused", "ReviewError", "SearchRefused", "StoreError", "EvidenceError", "UnknownToken",
                     "NotThere", "NotOfTheScan", "NotAsScanned", "NotKept", "NotRead"}, set()
    for path in Path(codestore.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and getattr(node.exc.func, "id", "") in raised:
                for constant in ast.walk(node.exc):
                    if isinstance(constant, ast.Constant) and isinstance(constant.value, str):
                        words |= {word.lower() for word in re.findall(r"[A-Za-z_]{3,}", constant.value)}
    assert words and not words - masking._ERROR_SAFE_WORDS


@pytest.mark.parametrize("text", ["plain", "数据", "a\x00b", "\U0001f600 beyond the BMP", "half \ud83d alone", ""])
def test_a_text_is_looked_for_as_a_class_file_has_it(text):
    held = classfile.encoded(text)
    assert b"\x00" not in held and classfile.decoded(held) == text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    assert text in classfile.texts(make_class("a/B", strings=("plain", "数据", "a", "b"))).values() or text not in ("plain", "数据")


def test_the_outline_of_a_class_says_what_reading_all_of_it_says():
    for name, data in {**LIBRARY, **OTHER, **APPLICATION, **MERGED}.items():
        if not name.endswith(".class"):
            continue
        outline, info = classfile.outline(data), classfile.read(data)
        assert (outline.name, outline.supertypes) == (info.name, info.supertypes), name
        for size in range(len(data)):
            try:
                assert classfile.outline(data[:size]) == outline, (name, size)     # what follows the methods is not read
            except classfile.Malformed:
                assert size < len(data) - 2


def test_files_of_one_path_are_told_apart_and_none_is_chosen_in_silence(tmp_path):
    jar = make_jar(extra={"com/acme/two/Extra.class": make_class("com/acme/two/Extra"), "application.properties": "server.port=9999\n"})
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-extra-1.0.jar": jar, "shop/other/shop-extra-1.0.jar": jar + b""}))
    for access in ("full", "masked"):
        service, scan_id = _server(out, tmp_path / access, access)
        with pytest.raises(Refused) as refusal:
            service.read_resource(scan_id, "application.properties")
        names = set(re.findall(r"[^\s,;]+(?: \(\d+\))?!/application\.properties", str(refusal.value)))
        read = {name: service.read_resource(scan_id, name) for name in names}
        assert len(names) == 2 and all(name == f"{answer['unit']}!/application.properties" for name, answer in read.items())
        if access == "full":
            assert {re.search(r"port=(\d+)", json.dumps(answer))[1] for answer in read.values()} == {"8080", "9999"}


def test_the_folders_of_a_delivery_are_masked_but_not_the_ones_everybody_has(shop, tmp_path):
    service, scan_id = _server(shop, tmp_path, "masked")
    masker = service._store(scan_id).masker
    assert masker.scrub_text("shop-1.0.zip!/shop/lib/vulnlib-1.0.0.jar").endswith("!/<folder1>/lib/vulnlib-1.0.0.jar")
    assert masker.scrub_text("found in shop/conf/logback.xml") == "found in <folder1>/conf/logback.xml"
    assert masker.scrub_text("a shop is a shop") == "a shop is a shop"


ADVISORY_TEXT = {"record": "GHSA-srch-0001", "text": "Flaw in org.vulnlib.StrictParser"}


def _application(tmp_path, added: dict, access: str = "full", **beside):
    """A server on the shop whose application holds ``added`` too, and which has the files ``beside`` it."""
    jar = make_jar(extra={**APPLICATION, "application.properties": SETTINGS, **added})
    return _server(_scan(tmp_path, {"shop/lib/shop-app-1.0.jar": jar, **beside}), tmp_path / access, access)


def _review(service, scan_id, *evidence, verdict="yes", vulnerability=CVE, reason="a note"):
    return service.record_review(scan_id, vulnerability, PURL, "call", verdict, reason, list(evidence))


def _nothing(kind, query):
    return {"search": {"kind": kind, "query": query}, "found": False}


def _all_that_is_shown(service, scan_id):
    names = [one["resource"] for one in service.list_resources(scan_id)["resources"]]
    return json.dumps([names, [service.read_resource(scan_id, name) for name in names],
                       service.search_code(scan_id, "config", "logging.level")])


def test_names_that_an_application_gave_are_masked_wherever_a_known_format_has_them(tmp_path):
    service, scan_id = _application(tmp_path, {}, "masked", **{
        "shop/conf/application-northPlant.yml": "logging:\n  level:\n    com.acme.hidden.NightJob: DEBUG\n",
        "shop/conf/options.ini": "[OrchidProcessing]\nregion=Oslo\n[main]\nsecurityManager.orchidStaff=x\n",
        "shop/conf/layout.xml": '<config><orchidRule tenantCode="Oslo"/></config>',
        "shop/conf/format.xml": '<root xmlns:orchidTenant="urn:internal"><orchidTenant:item/></root>',
        "shop/conf/logback.xml": '<configuration><logger name="com.acme.hidden.NightJob" level="INFO"/>'
                                 '<logger name="org.vulnlib.Parser" level="INFO"/></configuration>',
        "shop/conf/application.properties": "logging.level.com.acme.hidden.NightJob=DEBUG\n"
                                            "logging.level.org.vulnlib.Parser=DEBUG\nlogging.level.orchidGroup=DEBUG\n"
                                            "spring.cloud.gateway.routes[0].id=northZone\nspring.orchidStaff.url=x\n"})
    shown = _all_that_is_shown(service, scan_id)
    for name in ("NightJob", "com.acme", "Orchid", "Oslo", "orchid", "tenantCode", "northPlant", "northZone"):
        assert name not in shown, name
    # What everybody knows is still there to be read.
    for name in ("logging.level.org.vulnlib.Parser", "spring.cloud.gateway.routes[0].id", "[main]", "<config>",
                 "<configuration>", '<logger name=\\"org.vulnlib.Parser\\" level=', "logback.xml", "conf/application.properties"):
        assert name in shown, name


def test_a_text_that_begins_like_a_public_name_is_public_only_if_a_library_has_it(tmp_path):
    service, scan_id = _application(tmp_path, {}, "masked", **{
        "shop/conf/application.properties": "a=java.util.Map<com.acme.web.Entry>\nb=java.util.Map.northOrchid\n"
                                            "c=org.vulnlib.ShiftCode\nd=org.vulnlib.Parser\ne=java.util.HashMap\n"})
    shown = service.read_resource(scan_id, "conf/application.properties")["content"]
    assert not re.search("Orchid|ShiftCode|acme|Entry", shown)
    assert "org.vulnlib.Parser" in shown and "java.util.HashMap" in shown


def test_a_file_has_the_same_tokens_in_whichever_order_the_files_are_read(tmp_path):
    service, scan_id = _application(tmp_path, {}, "masked", **{
        f"shop/conf/{name}.yml": f"{name}Key: 1\nshared{name}: 2\n" for name in ("birch", "maple", "willow")})
    names = [one["resource"] for one in service.list_resources(scan_id)["resources"]]
    again, scan_again = _server(tmp_path / "out", tmp_path / "again", "masked")
    backwards = {name: again.read_resource(scan_again, name)["content"] for name in reversed(names)}
    assert {name: service.read_resource(scan_id, name)["content"] for name in names} == backwards


def test_the_class_that_a_newer_java_runs_is_searched_too(tmp_path, monkeypatch):
    """In a multi-release jar, Java 17 runs another Worker, which has its method from Parent."""
    newer = "META-INF/versions/17/org/otherlib/"
    for name, data in {
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n",
            "org/otherlib/Parent.class": make_class("org/otherlib/Parent", declares=("route",)),
            "org/otherlib/Worker.class": make_class("org/otherlib/Worker", declares=("route",)),
            "org/otherlib/Stage.class": make_class("org/otherlib/Stage", declares=("detail",)),
            newer + "Worker.class": make_class("org/otherlib/Worker", "org/otherlib/Parent"),
            newer + "Stage.class": make_class("org/otherlib/Stage", declares=("newerDetail",), strings=("newer-setting",))}.items():
        monkeypatch.setitem(OTHER, name, data)
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Caller.class": make_class("com/acme/web/Caller", virtual=(("org/otherlib/Worker", "route"),))})
    assert _classes(service.search_code(scan_id, "call", "org.otherlib.Parent.route")) == {"com.acme.web.Caller"}
    with pytest.raises(Refused, match="finds something"):
        _review(service, scan_id, _nothing("call", "org.otherlib.Parent.route"), ADVISORY_TEXT, verdict="no")
    hit, = service.search_code(scan_id, "string", "newer-setting", unit="libraries")["hits"]
    assert hit["unit"] == "otherlib-2.0.0.jar!/META-INF/versions/17"
    methods = lambda unit: {one["name"] for one in service.get_class(scan_id, "org.otherlib.Stage", unit=unit)["methods"]}  # noqa: E731
    assert "newerDetail" in methods(hit["unit"]) and "detail" in methods("otherlib-2.0.0.jar")
    cited = {name: hit[name] for name in ("unit", "class", "method", "descriptor", "at")}
    assert _review(service, scan_id, cited)["review"]["evidence"][0]["unit"] == hit["unit"]


def test_a_second_file_of_one_path_in_a_jar_is_named(tmp_path):
    archive = io.BytesIO(make_jar(extra={**APPLICATION, "application.properties": "rate=first\n",
                                         "com/acme/web/Cost.class": make_class("com/acme/web/Cost", strings=("winter",))}))
    with warnings.catch_warnings(), zipfile.ZipFile(archive, "a") as jar:
        warnings.simplefilter("ignore", UserWarning)
        jar.writestr("application.properties", "rate=second\n")
        jar.writestr("com/acme/web/Cost.class", make_class("com/acme/web/Cost", strings=("summer",)))
    service, scan_id = _server(_scan(tmp_path, {"shop/lib/shop-app-1.0.jar": archive.getvalue()}), tmp_path, "full")
    for kind, one, other in (("config", "first", "second"), ("string", "winter", "summer")):
        answers = [service.search_code(scan_id, kind, query) for query in (one, other)]
        assert sorted(answer["found"] for answer in answers) == [False, True]     # Java reads one of the two
        assert not any(answer["complete"] for answer in answers)
        assert all("same path" in json.dumps(answer["not_searched"]) for answer in answers)
        for query, answer in zip((one, other), answers):
            if not answer["found"]:
                with pytest.raises(Refused, match="not complete"):
                    _review(service, scan_id, _nothing(kind, query), ADVISORY_TEXT, verdict="no")


def test_a_static_call_on_a_class_that_is_not_there_may_run_an_inherited_method(tmp_path):
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Base.class": make_class("com/acme/web/Base", declares=("static route",)),
        "com/acme/web/Caller.class": make_class("com/acme/web/Caller", calls=(("com/acme/gone/Tenant", "route"),))})
    answer = service.search_code(scan_id, "call", "com.acme.web.Base.route")
    assert not answer["found"] and not answer["complete"] and "com.acme.gone.Tenant" in answer["may_be_related"]["classes"]
    with pytest.raises(Refused, match="not complete"):
        _review(service, scan_id, _nothing("call", "com.acme.web.Base.route"), ADVISORY_TEXT, verdict="no")


def test_a_call_that_names_its_method_for_good_is_no_call_of_another_class_s(tmp_path):
    above = lambda pool, _: b"\x01\xb7" + pool.member(10, "com/acme/web/Base", "work", "()V").to_bytes(2, "big") + b"\xb1"  # noqa: E731
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Base.class": make_class("com/acme/web/Base", declares=("static write", "work")),
        "com/acme/web/Child.class": make_class("com/acme/web/Child", "com/acme/web/Base", declares=("static write", "work"),
                                               extra_methods=(above,)),
        "com/acme/web/Caller.class": make_class("com/acme/web/Caller", calls=(("com/acme/web/Child", "write"),))})
    found = lambda query: _classes(service.search_code(scan_id, "call", query))  # noqa: E731
    assert found("com.acme.web.Child.write") == {"com.acme.web.Caller"} and not found("com.acme.web.Base.write")
    assert found("com.acme.web.Base.work") == {"com.acme.web.Child"} and not found("com.acme.web.Child.work")


def test_texts_of_annotations_are_found_whether_the_program_sees_them_or_not(tmp_path):
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Setting.class": make_class("com/acme/web/Setting", interface=True, default="live-profile"),
        "com/acme/web/Marked.class": make_class("com/acme/web/Marked", marks=(("Lcom/acme/web/Marker;", "saved-profile"),))})
    for text, name in (("live-profile", "Setting"), ("saved-profile", "Marked")):
        hit, = service.search_code(scan_id, "string", text)["hits"]
        assert hit["class"] == f"com.acme.web.{name}" and hit["as"] == "a value of an annotation"


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "gbk"])
def test_an_xml_file_is_read_in_the_encoding_it_has(tmp_path, encoding):
    declared = encoding.partition("-le")[0].partition("-be")[0]
    text = f'<?xml version="1.0" encoding="{declared}"?><!-- 数据 --><rule class="org.vulnlib.FileSource"/>'
    service, scan_id = _application(tmp_path, {"rules.xml": text.encode(encoding)})
    for kind, query in (("config", "FileSource"), ("config", "数据"), ("type", "org.vulnlib.FileSource")):
        assert "rules.xml" in {hit.get("resource") for hit in service.search_code(scan_id, kind, query)["hits"]}, (kind, query)
    assert "数据" in service.read_resource(scan_id, "rules.xml")["content"]


def test_what_the_limits_left_out_is_named_in_every_search_it_bears_on(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "JARS_MAX", 1)
    monkeypatch.setattr(codestore, "FILE_NAMES_MAX", 1)
    service, scan_id = _application(tmp_path, {"private.txt": "sample"}, **{
        "shop/conf/logback.xml": "<configuration>" + " " * (1 << 20) + "</configuration>"})
    for kind, query, unit in (("class", "NoSuchSource", None), ("class", "NoSuchSource", "libraries"), ("config", "configuration", None),
                              ("file", "nowhere.txt", "shop-app-1.0.jar"), ("file", "nowhere.txt", None)):
        answer = service.search_code(scan_id, kind, query, unit)
        assert not answer["found"] and not answer["complete"] and answer["not_searched"], (kind, query, unit)


def test_the_stand_in_of_a_setting_is_not_found_in_a_longer_one(tmp_path):
    service, scan_id = _application(tmp_path, {}, **{"shop/conf/shop.properties": "".join(f"acme.s{n}={n}\n" for n in range(12))})
    masker = service._store(scan_id).masker
    first, longer = (next(token for token in masker._rev_config_keys if token == name) for name in ("K1", "K10"))
    texts = [hit["text"] for query in (first, longer) for hit in service.search_code(scan_id, "config", query, access="masked")["hits"]]
    assert len(texts) == 2 and [text.split(" ")[0] for text in texts] == [first, longer]


def test_a_file_too_large_to_be_read_is_still_found_by_its_name(tmp_path):
    service, scan_id = _application(tmp_path, {}, **{"shop/conf/logback.xml": "<configuration>" + " " * (1 << 20) + "</configuration>"})
    assert service.search_code(scan_id, "file", "logback.xml")["found"]
    left, = service.search_code(scan_id, "config", "configuration")["not_searched"]
    assert left["unit"] == "conf" and "larger" in left["why"]


@pytest.mark.parametrize("table", ["resources", "classes", "units", "jars", "left_out", "for_java"])
def test_an_index_that_lacks_a_table_is_refused(shop, tmp_path, table):
    copy = tmp_path / "copy"
    shutil.copytree(shop, copy)
    index = json.loads((copy / "code/index.json").read_text())
    del index[table]
    (copy / "code/index.json").write_text(json.dumps(index))
    service, scan_id = _server(copy, tmp_path, "full")
    with pytest.raises(Refused, match="damaged"):
        service.search_code(scan_id, "config", "server.port")


def test_a_store_that_changes_after_a_search_is_no_evidence(shop, tmp_path):
    copy = tmp_path / "copy"
    shutil.copytree(shop, copy)
    service, scan_id = _server(copy, tmp_path, "full")
    query = {"kind": "config", "query": "server.port"}
    assert service.search_code(scan_id, **query)["found"]
    with zipfile.ZipFile(copy / "code/resources.zip", "w"):
        pass
    for reader, scanned in ((service, scan_id), _server(copy, tmp_path / "fresh", "full")):
        with pytest.raises(Refused, match="damaged"):
            _review(reader, scanned, {"search": query, "found": True})


def test_only_a_line_that_was_shown_can_be_cited(tmp_path):
    service, scan_id = _application(tmp_path, {"empty.properties": b""}, **{
        "shop/conf/application.properties": "# private note\r\n\fserver.port=88\r\nlogging.level.root=WARN\r\n"})
    lines = "conf/application.properties"
    line = lambda name, number: {"resource": name, "line": number}  # noqa: E731
    hit, = [one for one in service.search_code(scan_id, "config", "logging.level")["hits"] if one["resource"] == lines]
    assert hit["line"] == 3 and service.read_resource(scan_id, lines)["total_lines"] == 3
    assert _review(service, scan_id, line(lines, 3))["review"]["evidence"]
    with pytest.raises(Refused, match="out of range"):
        _review(service, scan_id, line(lines, 4))
    with pytest.raises(Refused, match="empty"):
        _review(service, scan_id, line("empty.properties", 1))
    masked, scanned = _server(tmp_path / "out", tmp_path / "lower", "masked")
    assert "private" not in masked.read_resource(scanned, lines)["content"]
    with pytest.raises(Refused, match="not shown"):
        _review(masked, scanned, line(lines, 1))


def test_a_review_of_several_vulnerabilities_needs_evidence_for_each(tmp_path):
    second = "CVE-2099-5555"
    service, scan_id = _server(_scan(tmp_path, _delivery(), second_advisory=second), tmp_path, "full")
    nothing = _nothing("call", "org.vulnlib.Parser.create")
    with pytest.raises(Refused, match=f"{second}.*what the flaw needs"):
        _review(service, scan_id, nothing, ADVISORY_TEXT, verdict="no", vulnerability=[CVE, second])
    assert not service.list_reviews(scan_id)["reviews"]       # neither of the two is saved
    also = {"record": "GHSA-srch-0002", "text": "Another flaw"}
    saved = _review(service, scan_id, nothing, ADVISORY_TEXT, also, verdict="no", vulnerability=[CVE, second])["reviews"]
    assert [one["verdict"] for one in saved] == ["no", "no"]


@pytest.mark.parametrize("access", ["none", "library", "masked"])
def test_a_review_written_at_a_higher_access_is_not_read_out_at_a_lower_one(shop, tmp_path, access):
    copy = tmp_path / "copy"
    shutil.copytree(shop, copy)
    service, scan_id = _server(copy, tmp_path, "full")
    _review(service, scan_id, {"search": {"kind": "string", "query": "jdbc:acme:ledger"}, "found": True},
            {"class": "com.acme.hidden.NightJob", "method": "sweepLedger"}, reason="jdbc:acme:ledger and hunter2pass")
    reader, scanned = _server(copy, tmp_path / access, access)
    review, = reader.list_reviews(scanned)["reviews"]
    assert review["verdict"] == "yes"
    assert not re.search("ledger|hunter2|NightJob|sweepLedger|shop-app", json.dumps(review), re.I)


def test_a_class_is_read_as_zipfile_reads_it_and_a_damaged_one_is_refused(tmp_path):
    data = LIBRARY[next(name for name in LIBRARY if name.endswith(".class"))]
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
        path = tmp_path / f"{method}.jar"
        with zipfile.ZipFile(path, "w", method) as archive:
            for name in ("a/Plain.class", "a/数据.class"):
                archive.writestr(name, data)
        sound = path.read_bytes()
        with codestore.ClassReader(None) as reader:
            assert [reader.entry_bytes(path, name) for name in ("a/Plain.class", "a/数据.class")] == [data, data]
        with zipfile.ZipFile(path) as archive:
            start = archive.getinfo("a/Plain.class").header_offset + 30 + len("a/Plain.class")
        for at in (start + 40, start - 3):      # in what is packed, and in the name before it
            damaged = tmp_path / f"{method}-{at}.jar"
            damaged.write_bytes(sound[:at] + bytes((sound[at] ^ 0x55,)) + sound[at + 1:])
            with codestore.ClassReader(None) as reader, pytest.raises(codestore.StoreError):
                reader.entry_bytes(damaged, "a/Plain.class")


COMMON_WORDS = ("server", "product", "conditions", "review", "module", "Flaw", "call", "input")


@pytest.mark.parametrize("named", ["package", "class", "group"])
def test_what_is_public_is_not_masked_where_the_application_has_names_of_common_words(tmp_path, monkeypatch, named):
    """A token in a sentence of binwitness's own, or in an advisory's, would tell which word it stands for."""
    monkeypatch.setattr(Service, "_advisory", lambda self, osv_id, packages: {
        "id": osv_id, "details": "A server of the product takes the call without review."})
    calls = {"virtual": (("org/vulnlib/StrictParser", "parse"),), "main": True}
    entry = {"com/acme/web/Entry.class": make_class("com/acme/web/Entry", **calls)}
    if named == "group":
        delivery = {f"lib/{word}-1.0.jar": make_jar(word, word, "1.0", extra=entry) for word in COMMON_WORDS}
    else:
        internal = "{}/Go" if named == "package" else "{}"
        delivery = {"lib/app.jar": make_jar(extra={
            **entry, **{f"{internal.format(word)}.class": make_class(internal.format(word), **calls) for word in COMMON_WORDS}})}
    delivered = _scan(tmp_path, delivery)
    masked, scan_id = _server(delivered, tmp_path / "masked", "masked")
    full, same_scan = _server(delivered, tmp_path / "full", "full")
    changed = {}

    def compare(shown, raw, at):
        if isinstance(shown, dict):
            for key in shown.keys() & raw.keys():
                compare(shown[key], raw[key], f"{at}.{key}")
        elif isinstance(shown, list):
            for one, other in zip(shown, raw):
                compare(one, other, at)
        elif isinstance(shown, str) and shown != raw and " " in raw:
            changed[at] = shown

    for tool, given in (("overview", ()), ("get_vulnerability", (CVE,)), ("get_component", (PURL,)), ("list_candidates", ()),
                        ("list_unidentified", ()), ("upgrade_plan", ()), ("review_queue", ())):
        compare(getattr(masked, tool)(scan_id, *given), getattr(full, tool)(same_scan, *given), tool)
    # The chains begin at a class of the application, and that name does not get out.
    assert changed and all("reachability" in at and re.search(r"\bC\d+ → StrictParser", text) for at, text in changed.items()), changed
    assert _review(masked, scan_id, ADVISORY_TEXT, verdict="no")["review"]["caution"] == reviews.ONLY_QUOTED
    with pytest.raises(Refused, match=r"^aspect is one of call, input, configuration, applies$"):
        masked.record_review(scan_id, CVE, PURL, "calls", "yes", "a note", [ADVISORY_TEXT])


def test_a_name_beside_the_words_of_binwitness_is_masked(tmp_path):
    words = min(part for parts in masking._own_words().values() for part in parts if re.match("[a-z]{4,} [a-z]", part))
    begins = words.split()[0]
    service, scan_id = _application(tmp_path, {
        f"{internal}.class": make_class(internal) for internal in ("server/Go", f"com/acme/{begins}/Go")}, "masked")
    masker = service._masked_context(scan_id)[0]
    sentence = next(iter(mcp_server.MATCHED_BY.split(". ")))
    text = masker.scrub_text(f"{sentence} server, com.acme.web.Entry")
    assert text.startswith(sentence) and not re.search("server|Entry|acme", text[len(sentence):])
    # A name can run into words that binwitness uses too.
    assert masker.scrub_text(words) == words and re.match(r"P\d+ ", masker.scrub_text(f"com.acme.{words}"))


def test_a_single_word_of_a_public_record_is_masked_where_it_is_a_name_of_the_application():
    record = {"summary": "Flaw in it", "status": "Analyzed", "references": ["https://example.org/a"], "cvss": 9.8}
    assert mcp_server._published(record) == {"Flaw in it", "https://example.org/a"}


def test_the_facts_are_read_without_opening_a_jar_once_per_class(tmp_path, monkeypatch):
    service, scan_id = _application(tmp_path, {f"com/acme/many/C{n}.class": make_class(f"com/acme/many/C{n}") for n in range(40)})
    opened = []
    monkeypatch.setattr(codestore, "open_zip", lambda path, real=codestore.open_zip: opened.append(path) or real(path))
    service.get_facts(scan_id)
    assert 0 < len(opened) < 10


WEB_XML = """<web-app xmlns="http://java.sun.com/xml/ns/javaee">
  <servlet>
    <servlet-name>ledgerGate</servlet-name>
    <servlet-class>org.vulnlib.GateServlet</servlet-class>
    <init-param><param-name>gateMode</param-name><param-value>ledgerValue</param-value></init-param>
    <init-param>
      <param-name>
        gatePath
      </param-name>
      <param-value>false</param-value>
    </init-param>
    <init-param><param-name>ledgerOfNight</param-name><param-value>1</param-value></init-param>
    <init-param><param-name>fieldOnly</param-name><param-value>1</param-value></init-param>
    <init-param><param-name>otherMode</param-name><param-value>1</param-value></init-param>
  </servlet>
  <servlet>
    <servlet-class>com.acme.web.Entry</servlet-class>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
  </servlet>
  <servlet>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
    <servlet-class>org.vulnlib.GateServlet</servlet-class>
  </servlet>
  <filter>
    <filter-class>org.vulnlib.GateServlet</filter-class>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
  </filter>
  <filter>
    <filter-class>org.vulnlib.LedgerFilter</filter-class>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
  </filter>
  <context-param><param-name>gateMode</param-name><param-value>1</param-value></context-param>
</web-app>
"""


@pytest.fixture
def gated(tmp_path, monkeypatch):
    """A delivery whose web.xml sets parameters of a published servlet, of its own one, and of one that is not there."""
    monkeypatch.setitem(LIBRARY, "org/vulnlib/GateServlet.class", make_class(
        "org/vulnlib/GateServlet", strings=("gateMode", "com.acme.hidden"), declares=("setGatePath(Ljava/lang/String;)V", "fieldOnly")))
    monkeypatch.setitem(OTHER, "org/otherlib/Modes.class", make_class("org/otherlib/Modes", strings=("otherMode",)))
    return _scan(tmp_path, {**_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML})


def _masked_web_xml(store) -> list[str]:
    key = next(key for key, meta in store.resources.items() if meta["path"].endswith("web.xml"))
    shown = dict(store.masker.mask_resource_lines("WEB-INF/web.xml", store.read_resource_text(key)))
    return [shown.get(number, "") for number in range(1, len(masking.lines_of(WEB_XML)) + 1)]


def test_the_init_parameters_of_a_published_servlet_are_named_below_full_access(gated):
    store = codestore.CodeStore.open(gated)
    lines = _masked_web_xml(store)
    named = {number for number, line in enumerate(lines, 1) if "gateMode" in line or "gatePath" in line}
    # A string of its jar and a property of its classes; not under the application's servlet, nor under a class that no
    # published jar has, nor before the class is known, nor as a parameter of the whole application.
    assert named == {5, 8, 26}
    everything = "\n".join(lines)
    for own in ("ledgerGate", "ledgerOfNight", "ledgerValue", "fieldOnly", "otherMode", "LedgerFilter", "acme"):
        assert own not in everything
    assert "false" in lines[9]


@pytest.mark.parametrize("name, text", {
    "a class of another namespace": '<web-app xmlns:x="urn:private"><servlet>{own}<x:servlet-class>{theirs}</x:servlet-class>{set}</servlet></web-app>',
    "only one of another namespace": '<web-app xmlns:x="urn:private"><servlet><x:servlet-class>{theirs}</x:servlet-class>{set}</servlet></web-app>',
    "only one in another case": "<web-app><servlet><Servlet-Class>{theirs}</Servlet-Class>{set}</servlet></web-app>",
    "a setting in another case": "<web-app><servlet><servlet-class>{theirs}</servlet-class>"
                                 "<Init-Param><param-name>gateMode</param-name></Init-Param></servlet></web-app>",
    "two classes in different cases": "<web-app><servlet>{own}<SERVLET-CLASS>{theirs}</SERVLET-CLASS>{set}</servlet></web-app>",
    "a filter's class in a servlet": "<web-app><servlet>{own}<filter-class>{theirs}</filter-class>{set}</servlet></web-app>",
    "two classes": "<web-app><servlet>{own}<servlet-class>{theirs}</servlet-class>{set}</servlet></web-app>",
    "two classes, the library's first": "<web-app><servlet><servlet-class>{theirs}</servlet-class>{own}{set}</servlet></web-app>",
    "two classes around it": "<web-app><servlet><servlet-class>{theirs}</servlet-class>{set}{own}</servlet></web-app>",
    "deeper": "<web-app><servlet>{own}<more><servlet-class>{theirs}</servlet-class></more>{set}</servlet></web-app>",
    "another root": "<gateway><servlet><servlet-class>{theirs}</servlet-class>{set}</servlet></gateway>",
    "another namespace": '<web-app xmlns="urn:private"><servlet><servlet-class>{theirs}</servlet-class>{set}</servlet></web-app>',
    "another element": "<web-app><gate><servlet-class>{theirs}</servlet-class>{set}</gate></web-app>",
}.items())
def test_only_a_deployment_descriptor_tells_whose_a_parameter_is(gated, name, text):
    masker = codestore.CodeStore.open(gated).masker
    parts = {"own": "<servlet-class>com.acme.web.Entry</servlet-class>", "theirs": "org.vulnlib.GateServlet",
             "set": "<init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>"}
    shown = lambda text: "".join(line for _, line in masker.mask_resource_lines("WEB-INF/web.xml", text.format(**parts)))  # noqa: E731
    assert "gateMode" in shown("<web-app><servlet><servlet-class>{theirs}</servlet-class>{set}</servlet></web-app>")
    assert "gateMode" not in shown(text)


def test_a_name_of_the_application_s_own_stays_masked_though_a_library_has_it_too(gated):
    text = WEB_XML.replace("gatePath", "com.acme.hidden")
    masker = codestore.CodeStore.open(gated).masker
    assert "acme" not in "\n".join(line for _, line in masker.mask_resource_lines("WEB-INF/web.xml", text))


def test_a_library_that_is_not_verified_as_published_names_no_init_parameter(gated):
    store = codestore.CodeStore.open(gated)
    for meta in store.units.values():
        meta["published"] = False
    assert not [line for line in _masked_web_xml(store) if "gateMode" in line]


def test_what_only_a_changed_copy_of_the_library_reads_stays_masked(gated, tmp_path):
    """Beside the published jar the delivery has one of the same class that nobody published."""
    changed = make_jar(extra={"org/vulnlib/GateServlet.class": make_class("org/vulnlib/GateServlet", strings=("ledgerOfNight",))})
    text = "\n".join(_masked_web_xml(codestore.CodeStore.open(_scan(tmp_path / "changed", {
        **_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML, "shop/lib/patched-gate.jar": changed}))))
    assert "ledgerOfNight" not in text
    # A class that the application's own jar brings along is the application's, and so are its parameters.
    own = make_jar(extra={**APPLICATION, "org/vulnlib/GateServlet.class": LIBRARY["org/vulnlib/GateServlet.class"]})
    store = codestore.CodeStore.open(_scan(tmp_path / "own", {**_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML,
                                                              "shop/lib/shop-app-1.0.jar": own}))
    shown = "\n".join(_masked_web_xml(store))
    assert "GateServlet" not in shown and "gateMode" not in shown


def test_what_the_application_s_classes_say_beside_a_merged_library_names_no_init_parameter(gated, tmp_path):
    merged = make_jar("com.acme", "shop-app", "1.0", extra={
        **APPLICATION, "org/vulnlib/GateServlet.class": LIBRARY["org/vulnlib/GateServlet.class"],
        "com/acme/hidden/Night.class": make_class("com/acme/hidden/Night", strings=("ledgerOfNight",)),
        "META-INF/maven/org.vulnlib/vulnlib/pom.properties": "groupId=org.vulnlib\nartifactId=vulnlib\nversion=1.0.0\n"})
    store = codestore.CodeStore.open(_scan(tmp_path / "merged", {
        **_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML, "shop/lib/shop-app-1.0.jar": merged}))
    shown = "\n".join(_masked_web_xml(store))
    assert "org.vulnlib.GateServlet" in shown and "gateMode" in shown and "ledgerOfNight" not in shown


def test_an_init_parameter_that_is_named_can_be_searched_for_and_cited(gated, tmp_path):
    server = Service(Config(results=tmp_path / "results", lookup="local", code_access="masked"),
                     net=Net(cache_dir=tmp_path / "c", transport=ScriptedTransport({}), offline=True))
    scan_id = server.open_result(str(gated))["scan_id"]
    assert {hit["line"] for hit in server.search_code(scan_id, "config", "gateMode")["hits"]} == {5, 26}
    assert not server.search_code(scan_id, "config", "ledgerOfNight")["found"]
