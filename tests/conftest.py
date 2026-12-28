"""What holds for every test."""
import pytest

from both_languages import differences
from binwitness import maven_names, report, scan, wording
from binwitness.chinese import CHINESE

JUDGES = {name: getattr(maven_names.Public, name) for name in ("why_not", "has_group", "has_version")}


def pytest_configure(config):
    config.addinivalue_line("markers", "judged(*names): which Maven names are public is judged as in a real scan, by a list of only these names")


@pytest.fixture(scope="session", autouse=True)
def every_name_is_public():
    """The packages of the tests are made up, and on no public list. Most tests are about what is done with an answer, so they ask
    about any name; those of which names are sent are marked ``judged``."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(maven_names.Public, "why_not", lambda self, *_, **__: None)
        patch.setattr(maven_names.Public, "has_group", lambda self, group: True)
        patch.setattr(maven_names.Public, "has_version", lambda self, version, just_told=frozenset(): True)
        yield


@pytest.fixture(scope="session", autouse=True)
def every_report_says_the_same_in_chinese():
    """Whatever a test makes a report of, that in Chinese has the same in the same places."""
    page = report._Report.page

    def in_both(self):
        made = page(self)
        if self.say is wording.ENGLISH:
            assert not differences(made, page(report._Report(self.result, self.reviews, self.decided, CHINESE)))
        return made
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(report._Report, "page", in_both)
        yield


@pytest.fixture(scope="session", autouse=True)
def every_sentence_of_a_scan_has_a_code():
    """Else a report in Chinese has it in English, or the part of it that has none."""
    def each(value):
        if isinstance(value, wording.Said):
            yield value
            yield from (one for part in value.values.values() for one in each(part))
        elif isinstance(value, (list, tuple, wording.Several)):
            yield from (one for part in (value.parts if isinstance(value, wording.Several) else value) for one in each(part))

    def add_codes(result):
        for entry, field in wording.sentences_of(result):
            for sentence in entry[field] if isinstance(entry[field], list) else [entry[field]]:
                parts = sentence.parts if isinstance(sentence, wording.Several) else [sentence]
                assert all(isinstance(part, wording.Said) for part in parts), (field, sentence)
                assert all(one.code for one in each(sentence)), (field, sentence)
        wording.add_codes(result)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(scan, "add_codes", add_codes)
        yield


@pytest.fixture(autouse=True)
def names_are_judged(request, monkeypatch):
    if marker := request.node.get_closest_marker("judged"):
        for name, judge in JUDGES.items():
            monkeypatch.setattr(maven_names.Public, name, judge)
        listed = maven_names.Listed(maven_names.packed(marker.args, {"maven-hashes": "2026-12-19", "osv-maven": "2026-12-20"}))
        monkeypatch.setattr(maven_names, "listed", lambda: listed)
