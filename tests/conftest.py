"""What holds for every test."""
import pytest

from binwitness import maven_names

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


@pytest.fixture(autouse=True)
def names_are_judged(request, monkeypatch):
    if marker := request.node.get_closest_marker("judged"):
        for name, judge in JUDGES.items():
            monkeypatch.setattr(maven_names.Public, name, judge)
        listed = maven_names.Listed(maven_names.packed(marker.args, {"maven-hashes": "2026-12-19", "osv-maven": "2026-12-20"}))
        monkeypatch.setattr(maven_names, "listed", lambda: listed)
