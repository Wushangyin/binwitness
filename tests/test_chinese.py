"""report.html in Chinese: that every sentence has its Chinese, and that this says no more and no less than the English. That the two pages
have the same numbers and names in the same places is checked wherever a test makes a report (conftest.py)."""
import ast
import copy
import importlib
import json
import lzma
import os
import re
import time
from collections import Counter
from pathlib import Path

import pytest

from binwitness import archive, cli, comparison, coverage, gate, licenses, nvd, output, reachability, report, uncovered, upgrades, vulns, wording
from binwitness.chinese import BY_CODE, CHINESE, TEXTS
from binwitness.wording import CODED, ENGLISH, Language, beside, coded, said, stored, stored_list, stored_parts, without_codes
from both_languages import ORIGINAL, Cells, differences
from test_masked_names import scanned, with_candidate, written
from test_report import CVE, HOSTILE, LIB, TAGS, Page, decided, marked, small, whole

SOURCE = Path(report.__file__).parent
FIELD = re.compile(r"\{([^{}]*)\}")
EARLIER = json.loads(lzma.decompress((Path(__file__).parent / "data/earlier/results.json.xz").read_bytes()))
for _of_a_version in EARLIER.values():
    # The candidate in them was put there by a test, which had no use for this.
    _of_a_version["online"]["summary"]["candidates"]["by_severity"] = {"HIGH": 1}


def chinese(result, reviews=0, decided=None):
    """The page in Chinese, once it is seen to say what that in English says."""
    result = json.loads(json.dumps(result))
    made = report._Report(result, reviews, decided, CHINESE).page()
    assert not differences(report._Report(result, reviews, decided).page(), made)
    return Page(made)


def test_how_many_more_places_a_script_is_in_is_said_beside_the_first_of_them():
    result = small([LIB], [])
    result["scripts_without_version"] = [{"package": "zqxone", "locations": ["zqx.war!/js/one.js"]},
                                         {"package": "zqxtwo", "locations": [f"zqx.war!/{n}/two.js" for n in range(3)]}]
    codes = [code for _, codes in Cells(report._Report(result, 0, None, CHINESE).page()).blocks for code in codes]
    assert "zqxone: zqx.war!/js/one.js" in codes and "zqxtwo: zqx.war!/0/two.js 及另外 2 处" in codes
    chinese(result)


# --- every sentence has its Chinese ----------------------------------------------------------------------------

# A sentence that is handed on: where it is said, and the tables it is from. Any other has to be written where it is said, or be of a
# table that is named there.
HANDED_ON = {
    ("coverage", "text"): [coverage.OF_SCRIPTS], ("report", "template"): [], ("report", "title"): [coverage.TITLES],
    ("report", "told"): [report.TURNED_OFF, report.NAMED_AS_OWN], ("report", "more_of"): [report.MORE_PLACES, report.MORE_COMPONENTS],
    ("report", "short[code]"): [reachability.NOT_ANALYSED_SHORT], ("report", "source"): [{of: (of, "of a severity") for of in vulns.SEVERITY_SOURCES}],
    ("report", "what"): [report.NOT_PUBLISHED],
    # What another module said already, or what a result has.
    ("wording", "template"): [],
    **{("report", made): [] for made in ("label", "warning", "step['meaning']", "stored(jar, 'reason')", "reachability.outcome(found)")}}
OF_TABLES = {"counted", "caveat", "caveat_text", "family_word", "_cited_as", "_source", "_left_out_as"}


def templates_in(table):
    """Those in a table of a module, which can have tables in it."""
    if isinstance(table, dict):
        return [one for value in table.values() for one in templates_in(value)]
    return [table]


def in_the_source():
    """Every sentence of the package that can be said in another language, as (code or None, template, sense); and where there is one that
    this cannot read."""
    found, unknown = [], []
    for path in sorted(SOURCE.glob("*.py")):
        module, tree = importlib.import_module(f"binwitness.{path.stem}") if path.stem != "__main__" else None, ast.parse(path.read_text("utf-8"))
        ours = {name for name in ("said", "coded") if getattr(module, name, None) is getattr(wording, name)}
        ours |= {"say", "_paragraph", "_title"} if path.stem == "report" else set()
        inside = {id(node): within.name for within in ast.walk(tree) if isinstance(within, ast.FunctionDef) for node in ast.walk(within)}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or getattr(node.func, "id", getattr(node.func, "attr", None)) not in ours or not node.args:
                continue
            at, given = f"{path.name}:{node.lineno}", list(node.args)
            code = given.pop(0) if getattr(node.func, "id", "") == "coded" else None
            if inside.get(id(node)) in OF_TABLES:
                continue
            if code is not None and not isinstance(code, ast.Constant):
                unknown.append(at)
                continue
            sense = next((ast.literal_eval(more.value) for more in node.keywords if more.arg == "sense"), None)
            for one in _choices(given[0]):
                made = _made(one, module)
                if made is None and (made := HANDED_ON.get((path.stem, ast.unparse(one)))) is None:
                    # What is a sentence already is only shown.
                    if not isinstance(one, ast.Call) or getattr(one.func, "id", "") not in ("said", "beside"):
                        unknown.append(f"{at}: {ast.unparse(one)}")
                    continue
                for template in made if code is None or isinstance(made, list) else [made]:
                    for each in templates_in(template):
                        found.append((code and code.value, *(each if each[1:] == ("of a severity",) else (each, sense))))
    return found, unknown


def _choices(node):
    return [*_choices(node.body), *_choices(node.orelse)] if isinstance(node, ast.IfExp) else [node]


def _made(node, module):
    """What an expression of nothing but texts gives, or one that takes them out of a table with a name in capitals."""
    try:
        return [ast.literal_eval(node)]
    except ValueError:
        pass
    names = [one for one in ast.walk(node) if isinstance(one, (ast.Name, ast.Attribute)) and re.fullmatch("[A-Z][A-Z_]+", getattr(one, "id", getattr(one, "attr", "")))]
    tables = [eval(compile(ast.Expression(one), "", "eval"), vars(module)) for one in names]
    tables = [one for one in tables if isinstance(one, (dict, str, tuple))]
    # A name that is what is looked up in a table is no sentence.
    return [one for one in tables if isinstance(one, dict)] or tables or None


def counted_in_the_source():
    calls = [node for path in SOURCE.glob("*.py") if path.stem != "progress" for node in ast.walk(ast.parse(path.read_text("utf-8")))
             if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "counted"]
    pairs = []
    for call in calls:
        try:
            pairs.append(ast.literal_eval(call.args[1]))
        except ValueError:      # those that stand in a list beside their numbers
            pairs += [one.value for one in ast.walk(ast.parse((SOURCE / "uncovered.py").read_text("utf-8")))
                      if isinstance(one, ast.Constant) and isinstance(one.value, str) and f"{{n}} {one.value}s" in TEXTS]
    return {uncovered.counted(1, one).template[1] for one in pairs}


SAID, UNKNOWN = in_the_source()
OF_THE_LANGUAGE = {", ", "; ", " or ", " and ", " ", "", " → ", "{text}.", "in the words of the scan: {text}", "{text} (in the words of the scan: {original})"}


def test_every_sentence_of_the_source_is_known_to_this_test():
    assert not UNKNOWN and len(SAID) > 500


def test_every_sentence_has_its_chinese_and_no_chinese_is_left_over():
    wanted = {wording._key(template, sense) for code, template, sense in SAID if code is None} | counted_in_the_source()
    assert not {key for key in wanted if key not in TEXTS}
    assert not set(TEXTS) - wanted - OF_THE_LANGUAGE


def test_every_code_has_its_chinese_and_the_english_beside_it_is_what_is_said():
    wanted = {(code, wording._key(template, None)) for code, template, _ in SAID if code is not None}
    wanted |= {(code + kind, text) for kind, texts in upgrades.CAVEAT_TEXTS.items() for code, text in texts.items()}
    wanted |= {(f"license/{family}", word) for family, word in licenses.FAMILY_WORDS.items()}
    wanted |= {(f"fix/{code}", text) for table in (reachability.CITED_AS, reachability.SOURCES, reachability.READ_FROM) for code, text in table.items()}
    wanted |= {(reason.replace("_", "-"), text) for reason, text in nvd.LEFT_OUT.items() if reason.startswith("sibling_")}
    assert not wanted ^ {(code, english) for code, (english, _) in BY_CODE.items()}


def of_both():
    """Every English template with what is said for it in Chinese; those for one and for many apart."""
    written = {(code, wording._key(template, sense)): template for code, template, sense in SAID}
    for code, key, text in [*((None, key, text) for key, text in TEXTS.items()), *((code, *both) for code, both in BY_CODE.items())]:
        english = written.get((code, key), key)
        yield from zip(*(one if isinstance(one, tuple) else (one, one) for one in (english, text)))


def test_a_sentence_takes_the_same_values_in_both_languages():
    assert not [(english, text) for english, text in of_both() if set(FIELD.findall(english)) != set(FIELD.findall(text))]


def test_a_sentence_has_the_same_figures_in_both_languages():
    def digits(text):
        return Counter(re.findall(r"\d+(?:\.\d+)*", FIELD.sub("", text)))
    assert not [(english, text) for english, text in of_both() if digits(english) != digits(text)]


# Sentences in which the values come in another order than in English. Two numbers that changed places are still the same two numbers, so
# whoever adds one here has read it.
TURNED = {
    "The scan sent {names} to {services} on the network": "services names",
    "not checked for {number} of {components}": "components number",
    "{n:,} package from {hosts} was taken for the deliverer's own and not looked up: nothing from there is known as public.": "hosts n:,",
    "{n:,} packages from {hosts} were taken for the deliverer's own and not looked up: nothing from there is known as public.": "hosts n:,",
    "{n:,} record in {file}; what they conclude is not part of this report": "file n:,",
    "{n:,} records in {file}; what they conclude is not part of this report": "file n:,",
    "and {n} more for {component}, lower than these (lower_fixed_versions in binwitness.json)": "component n",
    "no potential path from the application was found, and {n:,} of {of:,} could not be analysed": "of:, n:,",
    "{n:,} {there}": "there n:,",
    "{n:,} {there}: {ids}": "there n:, ids",
    "{n:,} {what}": "what n:,",
    "{number} of {components}": "components number",
    "{n} of {total} target classes (the others not searched)": "total n",
    "{n} of {total} target classes (the others not searched: shadowed by the application's classes of the same name)": "total n",
    "{outcome} on {day} ({asked}): {n:,} finding counted, {accepted:,} accepted; a vulnerability in several components is one for each": "day outcome asked n:, accepted:,",
    "{outcome} on {day} ({asked}): {n:,} findings counted, {accepted:,} accepted; a vulnerability in several components is one for each": "day outcome asked n:, accepted:,",
    "{packages} from {hosts} not looked up ({because})": "hosts packages because",
    "{packages} without metadata in {folders}: {names}": "folders packages names",
    "{product} was looked up as a product, by the version ranges in NVD's records: {n:,} of {records:,} cover this version": "product records:, n:,",
    "{what} in {host}": "host what",
    "{what} in {host} and {n} more": "host n what",
}


def test_the_values_come_in_the_order_that_was_read():
    turned = {(english, " ".join(FIELD.findall(text))) for english, text in of_both()
              if english in TURNED or FIELD.findall(english) != FIELD.findall(text)}
    assert turned == set(TURNED.items())


@pytest.mark.parametrize("english, chinese_of_it", [
    ("on {day} ({asked}): {n:,} finding", "计入 {n:,} 项，已接受 {accepted:,} 项"),
    ("Of {pairs}, {n:,} ha", "{n:,} 对有从应用的类到含缺陷的类的潜在路径，{without:,} 对未发现路径，{not_analysed} 对未能分析"),
    ("{n:,} of {records:,} cover this version", "{records:,} 条中有 {n:,} 条覆盖这个版本"),
    ("in {n:,} requests, {unanswered} of them", "共 {n:,} 个请求，其中 {unanswered} 个没有可用的答复"),
    ("not checked for {number} of {components}", "{components}中有 {number} 个没有核对"),
    ("{n} of {total} target classes", "{total} 个目标类中的 {n} 个"),
    ("all {all} artifacts, with the {behind} that", "全部 {all} 个构件，包括没有随之更新的 {behind} 个"),
    ("an online scan can tell {unread} of them", "有 {n} 对 CVE 与组件没有列入（{why}）；联网扫描可以判断其中 {unread} 对")])
def test_a_sentence_with_two_numbers_says_of_each_what_it_counts(english, chinese_of_it):
    found = [text for template, text in of_both() if english in template]
    assert found and all(chinese_of_it in text for text in found)


NO = re.compile(r"\b(?:not(?:hing)?|no|none|nobody|never|without|cannot|neither|un(?:available|known|readable|verified)|incomplete|outside|"
                r"out of scope|differ(?:s|ent|ently)|lacks|failed|too|left (?:out|behind)|held back|predates)\b", re.I)
NO_IN_CHINESE = re.compile("不|没|未|无|缺少|失败")
# Sentences that say it more often in one language than in the other, by how they begin: how often in English, and in Chinese.
SAID_OTHERWISE = {
    "INCOMPLETE, and a": (1, 2),
    "INCOMPLETE: not everything": (2, 1),
    "Left out at": (1, 0),
    "a path if": (1, 0),
    "ends before its": (0, 1),
    "ends before what": (0, 1),
    "jsDelivr file-hash index,": (0, 1),
    "manifest {digest} is": (0, 1),
    "neither a RAR": (1, 2),
    "nothing says that {target}": (3, 2),
    "only a version": (1, 0),
    "requirements files not": (5, 3),
    "script lookup failed,": (1, 2),
    "the application's classes": (0, 1),
    "the target is a": (1, 2),
    "{asked}: sent on to a": (2, 3),
    "{asked}: sent on to {host},": (2, 3),
    "{members} cannot go": (2, 1),
    "{n} libraries were": (1, 2),
    "{n} library was": (1, 2),
    "{n} of the records name this": (2, 3),
    "{n} of the records names": (2, 3),
    "{number} without a match": (3, 2),
    "{where}: could not": (1, 2),
}


def test_a_sentence_says_no_as_often_in_both_languages():
    """"Not counted" that became "counted" has the same values and figures, and none of the words that are never said."""
    def often(word, text):
        return len(word.findall(re.sub(r"--no-\w+", "", FIELD.sub("", text))))
    found = {(english, often(NO, english), often(NO_IN_CHINESE, text)) for english, text in of_both()}
    unlike = {(english, *numbers) for english, *numbers in found if numbers[0] != numbers[1]}
    known = {(english, *SAID_OTHERWISE[begins]) for english, _, _ in unlike for begins in SAID_OTHERWISE if english.startswith(begins)}
    assert unlike == known and len(unlike) == len(SAID_OTHERWISE)


def test_nothing_is_said_to_be_safe_or_absent_that_was_only_not_found():
    # What has a potential path is not "exploitable" for that, and what was not found may still be there.
    never = "安全(?!公告|页面)|无风险|没有风险|合格|达标|符合(?!包的写法)|疑似漏洞|可利用|不可达|不存在|无漏洞|(?<!不表示)没有漏洞"
    assert not [text for _, text in of_both() if re.search(never, text)]


def test_the_marks_beside_chinese_are_chinese_marks():
    beside_chinese = r"[\u4e00-\u9fff}]\s*[,;:()?!](?!\w*}|\d)|[,;:()?!]\s*[\u4e00-\u9fff]"
    assert not [text for _, text in of_both() if re.search(beside_chinese, text) and re.search(r"[\u4e00-\u9fff]", text)]


def test_one_word_that_says_two_things_has_two_words():
    """"Why" is asked of a jar that nobody knows, and of a step in a list of changes."""
    assert TEXTS["Why"] != TEXTS["Why", "of a step"]
    assert (CHINESE("Why"), CHINESE("Why", sense="of a step")) == (TEXTS["Why"], TEXTS["Why", "of a step"])
    assert ENGLISH("Why") == ENGLISH("Why", sense="of a step") == "Why"
    assert CHINESE(said("Why", sense="of a step")) == TEXTS["Why", "of a step"]


def test_a_sentence_without_chinese_is_an_error_and_never_english():
    language = Language("zh-CN", {}, {})
    for sentence in ("Vulnerabilities", said("Vulnerabilities"), coded("not-in-the-table", "nobody knows it")):
        with pytest.raises(KeyError):
            language(sentence)


def test_what_is_put_into_a_sentence_is_escaped_in_it_and_the_sentence_too():
    language = Language("zh-CN", {"{file} & {name}": "{name}和<{file}>"})
    made = language("{file} & {name}", file=report._code("a<b"), name="<i>")
    assert made == "&lt;i&gt;和&lt;<code>a&lt;b</code>&gt;" and isinstance(made, wording.Markup)


@pytest.mark.parametrize("template, values, told", [
    ("共{n}个", {"n": 3}, "共 3 个"), ("共 {n} 个", {"n": 3}, "共 3 个"), ("见{what}。", {"what": "report.html"}, "见 report.html。"),
    ("{one}（{two}）", {"one": "lib 1.0", "two": "高危"}, "lib 1.0（高危）"), ("{one}：{two}", {"one": "原因", "two": "中文"}, "原因：中文"),
    ("由{one}带来", {"one": "某库"}, "由某库带来"), ("{n} 个 {one} 项目", {"n": 2, "one": ".NET"}, "2 个 .NET 项目"),
    ("{n} 个{one}文件", {"n": 2, "one": ".NET"}, "2 个.NET 文件"), ("{one}.csv", {"one": "报告"}, "报告.csv"),
    ("{one} <{two}>", {"one": "中文", "two": report._code("a")}, "中文 &lt;<code>a</code>&gt;"),
    ("{one}和{two}", {"one": "a", "two": report._code("b")}, "a 和 <code>b</code>")])
def test_there_is_one_space_between_chinese_and_other_letters(template, values, told):
    assert Language("zh-CN", {"": template})("", **values) == told


def test_the_time_a_long_list_takes_grows_with_its_length_and_not_with_the_square_of_it():
    names = [f"GHSA-0000-0000-{number:05}" for number in range(40_000)]
    began = time.perf_counter()
    told = CHINESE.joined([wording.Shown(name) for name in names])
    # By the square of it this took minutes; now a fraction of a second.
    assert time.perf_counter() - began < 20 and told == "、".join(names)


# --- what a page says is what the result says ------------------------------------------------------------------

def figures(result, decided=None):
    """What the table at the top says, by the English name of the row."""
    result = json.loads(json.dumps(result))
    english = [row for heading, row in Page(report._Report(result, 0, decided).page()).rows if heading == "Vulnerabilities and components" and len(row) == 2]
    page = chinese(result, decided=decided)
    ours = [row for heading, row in page.rows if heading == TEXTS["Vulnerabilities and components"] and len(row) == 2]
    return {name: said for (name, _), (_, said) in zip(english, ours, strict=True)}, page


def test_nothing_found_is_not_nothing_looked_up():
    looked_up, page = figures(small([LIB]))
    assert looked_up["Vulnerabilities"] == "0" and "在已查询的内容中没有发现漏洞" in page.under("3. ")
    turned_off, page = figures(small([LIB], vulnerabilities=False))
    assert turned_off["Vulnerabilities"] == "未查询" and "Known to be exploited" not in turned_off
    assert "没有查询漏洞" in page.under("3. ") and "没有发现" not in page.under("3. ")


def test_a_lookup_that_failed_is_neither_of_them():
    failed, page = figures(small([LIB + "?"], incomplete={"vulnerabilities_not_checked": 1}))
    for row in ("Vulnerabilities", "Known to be exploited", "Malicious packages"):
        assert failed[row].startswith("不清楚；1 个组件中有 1 个") and "0" not in failed[row]
    assert failed["Not looked up or not known"].startswith("不完整：") and "没有发现" not in page.under("3. ")


def test_a_part_that_was_not_looked_up_is_said_beside_the_number():
    partly, page = figures(small([LIB, "npm:other@2.0.0?"], [(CVE, "HIGH", [LIB])], incomplete={"vulnerabilities_not_checked": 1}))
    assert partly["Vulnerabilities"] == "1（高危 1）；2 个组件中有 1 个没有核对" and partly["Not looked up or not known"].startswith("不完整：")


def test_what_nobody_rated_and_what_is_exploited_is_said_so():
    result = small([LIB], [(CVE, "UNKNOWN", [LIB]), ("CVE-2026-1001", "CRITICAL", [LIB], {"kev_date_added": "2026-02-03"}),
                           ("MAL-2026-1", "CRITICAL", [LIB], {"malicious": True})])
    result["summary"]["kev_catalog_entries"] = 1
    told, page = figures(result)
    assert told["Vulnerabilities"] == "3（严重 2，等级未知 1）".replace("，", "、") and told["Known to be exploited"] == "1" == told["Malicious packages"]
    headings = [heading for heading in page.said if heading.startswith(("CVE-", "MAL-"))]
    assert [heading.partition("：")[2] for heading in headings] == ["严重、恶意包", "严重、已知被利用（2026-02-03 列入 KEV 目录）", "等级未知"]


def outcome(**found):
    return CHINESE(reachability.outcome(found))


@pytest.mark.parametrize("code", reachability.NOT_ANALYSED)
def test_what_was_not_analysed_is_not_said_to_have_no_path(code):
    # As an earlier version wrote it, with the reason in English alone.
    told = outcome(finding="not_analysed", reason_code=code, reason=reachability.NOT_ANALYSED[code])
    assert told.startswith("未分析：") and "发现路径" not in told and ORIGINAL not in told


def test_no_path_found_is_not_no_path():
    result = marked(EARLIER["1.19.0"]["online"], "zqx")
    reached = [(affected["reachability"], key, purl) for key, one in result["vulnerabilities"].items() for purl, affected in one["affects"].items()
               if affected.get("reachability")]
    kinds = {found["finding"] for found, _, _ in reached}
    assert {"potential_path", "no_path_found", "not_analysed"} >= kinds and len(kinds) > 1
    page = chinese(result)
    for found, key, _ in reached:
        there = page.under(key)
        assert {"potential_path": "潜在路径", "no_path_found": "未发现路径", "not_analysed": "未分析："}[found["finding"]] in there
    assert "未发现路径也不能证明缺陷不能被利用" in page.under(TEXTS["Whether the application can reach a flaw"])


def test_an_acceptance_that_ended_is_told_from_one_that_holds(tmp_path):
    result = small([LIB], [(CVE, "HIGH", [LIB])])
    held = decided(result)
    assert "有效期至 2099-01-01" in chinese(result, decided=held).text
    for code in gate.WHY_NOT:
        entry = {**held["acceptances"][0], "state": "void", "until": "2026-01-01"}
        entry["why"] = [{"code": code, "text": str(gate._why(code, CVE, [CVE], "2026-01-01", "1.0.0"))}]
        there = [row for _, row in chinese(result, decided={**held, "acceptances": [entry], "exit_status": gate.COUNTS, "counted": [{}]}).rows if row[0] == CVE]
        assert there[0][4].startswith("无效：") and ORIGINAL not in there[0][4] and there[0][2:4] == ["Security <team>", "never given input"]


# --- results of earlier versions -------------------------------------------------------------------------------

@pytest.mark.parametrize("lookup", ["online", "offline"])
@pytest.mark.parametrize("version", EARLIER)
def test_the_result_of_an_earlier_version_has_a_page_in_chinese(version, lookup):
    result = EARLIER[version][lookup]
    assert result["tool"]["version"] == version and CODED not in json.dumps(result)
    page = chinese(result)
    # What its version, or the one now, has no code for is marked, and not passed off as ours.
    warnings = page.under(TEXTS["Warnings of the scan"])
    assert warnings.count(ORIGINAL) and {sentence[:20] for sentence in result["warnings"]} == {
        sentence[:20] for sentence in result["warnings"] if sentence[:20] in warnings}


def test_what_an_earlier_version_has_a_code_for_is_in_chinese():
    of_code = {"code": "vendored-fork", "text": "worded otherwise in those days"}
    told = CHINESE(stored(of_code, "text", [coded("no-json-object", "holds no JSON object")]))
    assert told == f"{BY_CODE['no-json-object'][1]}（{ORIGINAL}worded otherwise in those days）"
    assert CHINESE(stored({"text": "holds no JSON object"}, "text")) == BY_CODE["no-json-object"][1]
    assert CHINESE(stored({"text": "said by nobody"}, "text")) == f"{ORIGINAL}said by nobody"
    # A later version can have codes, and values of one, that this one does not know.
    for made_of in ({"code": "of-tomorrow"}, {"code": "listed-in", "values": {"place": "yarn.lock"}}, {"code": "listed-in"}, "text", 3, [], {}):
        assert CHINESE(stored({"text": "listed there", "text_coded": made_of}, "text")) == f"{ORIGINAL}listed there"


def test_the_requirers_of_an_earlier_result_are_names_and_not_a_quotation():
    entry = {"code": "held-by-range", "target": "2.0.0", "requirers": "a@1.0.0 (^1.0.0), the project itself (~1.2) and 4 more"}
    entry["text"] = upgrades.CAVEATS["held-by-range"].format(**entry)
    told = CHINESE(upgrades.caveat_text(entry))
    assert "a@1.0.0（^1.0.0）" in told and "项目自身（~1.2）" in told and ORIGINAL not in told
    assert str(upgrades.caveat_text(entry)) == entry["text"]


# --- what a result has beside its English ----------------------------------------------------------------------

@pytest.fixture(scope="module", params=[True, False], ids=["online", "offline"])
def scan_of_all_kinds(request, tmp_path_factory):
    place = tmp_path_factory.mktemp("codes")
    with pytest.MonkeyPatch.context() as patch:
        # The machine that 1.19.0 ran on had no extractor for rar and 7z. One that has gives another reason for not reading these.
        patch.setattr(archive.shutil, "which", lambda name: None)
        out, result = scanned(place, [written("zip", place)], online=request.param)
    return out, result


def test_without_the_codes_a_result_is_what_1_19_0_wrote_of_the_same_delivery(scan_of_all_kinds):
    out, result = scan_of_all_kinds
    result = json.loads((out / "binwitness.json").read_text("utf-8"))
    assert sum(key.endswith(CODED) for key, _ in pairs_of(result)) > 20
    before = copy.deepcopy(EARLIER["1.19.0"]["offline" if result["options"]["offline"] else "online"])
    if not result["options"]["offline"]:
        # The test that made it put a candidate in, which no scan of this delivery finds.
        with_candidate(out, result)
        result["summary"]["candidates"]["by_severity"] = {"HIGH": 1}
    assert without(before) == without(without_codes(result))


def without(result):
    """Without what is another each time, and the version."""
    for name in ("identity", "started", "finished", "tool"):
        del result[name]
    assert not result.pop("source_only", None)      # since 1.22.0
    for asked in (result["data_sources"].get("online") or {}).values():
        asked.pop("oldest", None), asked.pop("newest", None)
    return without_what_python_says(result)


def without_what_python_says(value):
    if isinstance(value, dict):
        return {key: without_what_python_says(one) for key, one in value.items()}
    if isinstance(value, list):
        return [without_what_python_says(one) for one in value]
    if not isinstance(value, str):
        return value
    # Which system it was made on stands in a zip, so on Windows the same jars are other files.
    if os.name == "nt" and re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", value):
        return "a hash"
    # What each kind of compression had to say: 3.14 knows one more than 3.13.
    return re.sub(r"(cannot open \(ReadError: ).*\)$", r"\1)", value, flags=re.S)


def pairs_of(value):
    for key, one in value.items() if isinstance(value, dict) else [("", one) for one in value]:
        yield key, one
        if isinstance(one, (dict, list)):
            yield from pairs_of(one)


def test_what_a_code_stands_for_is_the_english_beside_it(scan_of_all_kinds):
    out, _ = scan_of_all_kinds
    result = json.loads((out / "binwitness.json").read_text("utf-8"))
    seen = 0
    for entry, field in wording.sentences_of(result):
        sentences, made_of = entry[field], entry[field + CODED]
        for sentence, one in zip(*(told if isinstance(entry[field], list) else [told] for told in (sentences, made_of)), strict=True):
            # Every value of the code is in the sentence, and the sentence begins or ends as that of the code does.
            template = BY_CODE[one["code"]][0]
            assert all(str(value) in sentence for value in one.get("values", {}).values() if isinstance(value, str)), sentence
            apart = FIELD.split(template)[::2]
            assert sentence.startswith(apart[0]) or sentence.endswith(apart[-1]), (sentence, template)
            seen += 1
    assert seen > 10


def test_a_page_in_chinese_has_no_english_but_what_is_somebody_elses(scan_of_all_kinds):
    out, result = scan_of_all_kinds
    result = copy.deepcopy(result)
    if not result["options"]["offline"]:
        with_candidate(out, result)
        result["summary"]["candidates"]["by_severity"] = {"HIGH": 1}
    result = json.loads(json.dumps(result))
    page = Cells(report._Report(result, 0, None, CHINESE).page())
    ours = {id(sentence) for entry, field in wording.sentences_of(result) for sentence in (entry[field] if isinstance(entry[field], list) else [entry[field]])}
    names = {key: value for key, value in result.items() if key != "reachability"}       # of which only the counts are used
    theirs = "\n".join(value for key, value in pairs_of(names) if isinstance(value, str) and id(value) not in ours and not key.endswith(CODED))
    for text, _ in page.blocks:
        # What stands between backticks or begins with our own name is a command; what a library or the system says of an error is marked as a diagnosis.
        for words in re.findall(r"[A-Za-z][a-z]+(?: [a-z]{2,})+", re.sub("`[^`]+`|binwitness [a-z]+[a-z ]*|原始诊断：[^，；）]+", "", "".join(text))):
            assert words in theirs or words == "Maven group", "".join(text)


# --- a result that was changed, or put in another order --------------------------------------------------------

def warned(*pairs):
    result = whole(small([LIB]))
    result["warnings"], result["warnings_coded"] = [text for text, _ in pairs], [made_of for _, made_of in pairs]
    return result


def in_both(result):
    """The pages of a result as it is read from its file."""
    result = json.loads(json.dumps(result))
    return [report._Report(result, 0, None, language).page() for language in (ENGLISH, CHINESE)]


def test_what_was_taken_out_of_a_sentence_does_not_come_back_in_chinese():
    """Somebody has taken a name out of a result before it is handed on, and not the same out of what stands beside it."""
    whole_one = coded("osv-name-not-checked", "OSV: vulnerabilities of {package} not checked: {why}", package="internal-347", why="failed")
    made_of = wording._made_of(whole_one)
    assert "internal-347 的漏洞没有核对" in in_both(warned((whole_one, made_of)))[1]
    for taken_out in (whole_one.replace("internal-347", "[redacted]"), "a warning of another kind"):
        for page in in_both(warned((taken_out, made_of))):
            assert "internal-347" not in page and taken_out in page
        assert f"扫描记录原文：{taken_out}" in in_both(warned((taken_out, made_of)))[1]
    # A number is as much a part of it, and so is a name in a sentence within it.
    few = coded("first-few", "{names} and {n} more", names=["a-1", "b-2"], n=1207)
    listed = coded("listed-in", "listed in {file}", file=few)
    assert "a-1、b-2 及另外 1207 个" in in_both(warned((listed, wording._made_of(listed))))[1]
    for old, new in (("1207", "12"), ("b-2", "[redacted]")):
        page = in_both(warned((listed.replace(old, new), wording._made_of(listed))))[1]
        assert old not in page and f"扫描记录原文：{listed.replace(old, new)}" in page


def test_what_was_taken_out_of_an_advice_does_not_come_back_from_the_fields_beside_it():
    entry = json.loads(json.dumps(upgrades.caveat("relocated", package="org.internal:lib", moved_by="its POM")))
    assert "org.internal:lib" in CHINESE(upgrades.caveat_text(entry))
    entry["text"] = entry["text"].replace("org.internal:lib", "[redacted]")
    assert CHINESE(upgrades.caveat_text(entry)) == f"扫描记录原文：{entry['text']}"


@pytest.mark.parametrize("beside_it", [1, "listed-in", True, {}, [], [None], [1], ["listed-in"], {"code": "listed-in"}, [{"code": ["listed-in"]}] * 2, [{"code": "listed-in"}] * 2,
                                       [{"code": "listed-in", "values": ["yarn.lock"]}] * 2, [{"code": "listed-in", "values": {"file": {"parts": 3}}}] * 2,
                                       [{"code": "first-few", "values": {"names": None, "n": "x"}}] * 2, [{"code": "listed-in", "values": {"file": "yarn.lock"}}]],
                         ids=str)
def test_no_sentence_is_lost_where_what_stands_beside_it_cannot_be_used(beside_it):
    result = warned(("listed in yarn.lock", None), ("CISA KEV catalog unavailable: timeout", None))
    english, _ = in_both(result)
    result["warnings_coded"] = beside_it
    # Every other sentence of a result can have the like beside it.
    for entry, field in list(wording.sentences_of(result)):
        entry.setdefault(field + CODED, beside_it)
    same, translated = in_both(result)
    assert same == english and "扫描记录原文：CISA KEV catalog unavailable: timeout" in translated and "yarn.lock" in translated


def test_a_result_whose_fields_were_sorted_has_the_same_pages(scan_of_all_kinds):
    out, _ = scan_of_all_kinds
    result = json.loads((out / "binwitness.json").read_text("utf-8"))
    block = {"caveats": [json.loads(json.dumps(licensed("1.0.0", ["MIT"], "1.1.0", ["GPL-3.0-only"])))]}
    if "candidates" in result["summary"]:
        result["summary"]["candidates"].setdefault("by_severity", {})
    in_order = in_both(result)
    for page, language in zip(in_order, (ENGLISH, CHINESE)):
        again = json.loads(json.dumps(result, sort_keys=True))
        assert sorted(report._Report(again, 0, None, language).page()) == sorted(page)
    assert CHINESE(upgrades.caveat_text(json.loads(json.dumps(block["caveats"][0], sort_keys=True)))) == CHINESE(upgrades.caveat_text(block["caveats"][0]))


def licensed(version, before, target, after):
    """The caveat of an upgrade to a version under another license, as it is in a result."""
    declared = {version: {"names": before, "family": licenses.family(before)}, target: {"names": after, "family": licenses.family(after)}}
    block = {"verdict": "upgrade", "target": target, "caveats": []}
    upgrades.note_license_changes([{"purl": f"pkg:npm/lib@{version}", "ecosystem": "npm", "name": "lib", "version": version, "upgrade": block}], [],
                                  lambda ecosystem, name, at: declared[at], 1)
    caveat, = block["caveats"]
    if made_of := wording._made_of(caveat["text"]):
        caveat["text" + CODED] = made_of
    return caveat


def test_one_license_or_another_is_not_both_once_the_result_is_a_file():
    caveat = licensed("1.0.0", ["MIT", "BSD-3-Clause"], "1.1.0", ["AGPL-3.0-only", "GPL-3.0-only"])
    before = CHINESE(caveat["text"])
    assert "MIT 或 BSD-3-Clause" in before and "AGPL-3.0-only 或 GPL-3.0-only" in before
    assert CHINESE(upgrades.caveat_text(json.loads(json.dumps(caveat)))) == before


def test_which_command_updates_a_package_is_not_guessed():
    """What npm is told, a Python project has no use for."""
    entry = json.loads(json.dumps(upgrades.caveat("within-ranges", "/python", target="1.1.0", how="uv lock --upgrade-package lib")))
    assert "uv lock --upgrade-package lib" in CHINESE(upgrades.caveat_text(entry))
    del entry["how"]
    entry["package"] = "lib"
    assert CHINESE(upgrades.caveat_text(entry)) == f"扫描记录原文：{entry['text']}"


def test_a_package_can_have_a_name_that_ends_like_a_field_with_a_code():
    held = {"missing": {"abc": {"code": 1}, "abc_coded": "2", "xyz_coded": {"code": "x"}}, "reason": "listed in a", "reason_coded": {"code": "listed-in", "values": {"file": "a"}},
            "warnings": ["x"], "warnings_coded": [None, {"code": "listed-in"}]}
    assert without_codes(held) == {"missing": {"abc": {"code": 1}, "abc_coded": "2", "xyz_coded": {"code": "x"}}, "reason": "listed in a", "warnings": ["x"]}


# --- names -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("language", [ENGLISH, CHINESE], ids=["en", "zh-CN"])
def test_what_cannot_be_seen_in_a_name_is_shown_in_both_languages(language):
    """A name with a letter that turns the text around, or has no width, looks like another name."""
    name, shown = "li\u202eb\u200b\u2066x\x07", "li\\u202eb\\u200b\\u2066x\\u0007"
    result = whole(small([f"npm:{name}@1.0.0"], [(CVE, "HIGH", [f"npm:{name}@1.0.0"], {"summary": f"flaw of {name}"})], unidentified=[f"{name}.jar"]))
    result["warnings"] = [f"nobody knows {name}", coded("listed-in", "listed in {file}", file=name)]
    result["warnings_coded"] = [None, {"code": "listed-in", "values": {"file": name}}]
    held = {**decided(result), "acceptances": [{**decided(result)["acceptances"][0], "accepted_by": name, "reason": name}]}
    page = report._Report(json.loads(json.dumps(result)), 0, held, language).page()
    assert not re.search("[\u200b\u202e\u2066\x07]", page) and page.count(shown) > 8
    for place in ("<title>", "<h4", "<p>", "<td", "<li>"):
        assert place in page


@pytest.mark.parametrize("language", [ENGLISH, CHINESE], ids=["en", "zh-CN"])
@pytest.mark.parametrize("name, shown", [
    # Not drawn, by Unicode's property for that, or turns the text around.
    ("li\u034fb", "li\\u034fb"), ("li\u115fb", "li\\u115fb"), ("li\u3164b", "li\\u3164b"), ("lib\ufe0f", "lib\\ufe0f"), ("\ufe0flib", "\\ufe0flib"),
    ("lib\U000e0101", "lib\\U000e0101"), ("li\U000e0041b", "li\\U000e0041b"), ("li\u00adb", "li\\u00adb"), ("li\u2067b", "li\\u2067b"),
    ("é\ufe0f", "é\\ufe0f"), ("e\u0301\ufe0f", "e\u0301\\ufe0f"), ("库\u034f\ufe0f", "库\\u034f\\ufe0f"),
    # What is written so in some language: Chinese letters, also one of which a shape is chosen, Japanese ones, marks on a letter, the wide space, a sign.
    *((name, name) for name in ("组件库", "葛\U000e0100城", "ひらがな", "が", "か\u3099", "カタカナー", "é", "e\u0301", "Việt", "全角\u3000空格", "⚠\ufe0f", "№ 1", "Ω"))],
    ids=ascii)
def test_what_is_not_drawn_is_shown_and_what_is_written_is_left_as_it_is(name, shown, language):
    result = whole(small([f"npm:{name}@1.0.0"], [(CVE, "HIGH", [f"npm:{name}@1.0.0"], {"summary": f"flaw of {name}"})]))
    page = report._Report(json.loads(json.dumps(result)), 0, None, language).page()
    assert page.count(shown) > 3 and (name == shown or name not in page)


def test_nothing_from_a_delivery_is_markup_in_chinese_either():
    result = EARLIER["1.19.0"]["online"]
    page = chinese(marked(result, HOSTILE))
    assert {tag for tag, _ in page.tags} <= TAGS and not page.others and HOSTILE in page.text


# --- how it is asked for ---------------------------------------------------------------------------------------

def test_the_page_is_in_the_language_that_is_asked_for_and_in_english_else(tmp_path, monkeypatch, capsys):
    (tmp_path / "result").mkdir()
    (tmp_path / "result/binwitness.json").write_text(json.dumps(small([LIB], [(CVE, "HIGH", [LIB])])), "utf-8")
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    monkeypatch.setenv("LC_ALL", "zh_CN.UTF-8")

    def made(*options):
        assert cli.main(["report", str(tmp_path / "result"), *options]) == 0
        said = capsys.readouterr()
        return (tmp_path / "result/report.html").read_text("utf-8"), said.out + said.err
    (english, told), (other, told_of_other), (named, _) = made(), made("--language", "zh-CN"), made("--language", "en")
    assert '<html lang="en">' in english and named == english and '<html lang="zh-CN">' in other and TEXTS["4. The components"] in other
    assert told == told_of_other        # the command itself speaks English
    assert not differences(english, other)
    with pytest.raises(SystemExit):
        cli.main(["report", str(tmp_path / "result"), "--language", "fr"])


def test_what_is_for_programs_is_in_english_whatever_is_asked_for(scan_of_all_kinds, tmp_path):
    _, result = scan_of_all_kinds
    output.write_all(result, tmp_path)
    for path in [*tmp_path.glob("*.csv"), tmp_path / "binwitness.json"]:
        assert not re.search("[，。；：（）]|没有|查询|公告", path.read_text("utf-8-sig")), path.name
    assert len([*tmp_path.glob("*.csv")]) > 3
