"""What an offline scan could not look up, for a machine that can. The public Maven artifacts whose license or published
POM is not in the cache go out as a list, which can be read and cut; the answers come back as a response cache."""
from __future__ import annotations

import unicodedata
from collections.abc import Callable
from typing import NamedTuple

from binwitness import maven, outgoing
from binwitness.licenses import UNKNOWN
from binwitness.maven_names import EVERYBODY
from binwitness.net import Net, NetError, map_parallel
from binwitness.outgoing import in_groups
from binwitness.scan import lacks_published_pom

LICENSE, POM = "license", "pom"
# What a scan asks for each of them, so that the cache holds the answers under the requests the next scan makes.
ASKED = {LICENSE: lambda net, coordinate: maven.licenses_for(net, coordinate, None), POM: maven.published_poms}


class Wanted(NamedTuple):
    artifacts: dict[str, list[str]]     # groupId:artifactId:version -> which of ASKED
    not_public: list[str]               # those that the local copy of Maven Central's index does not list


class Fetched(NamedTuple):
    found: dict[str, int]       # by what was asked, how often there was an answer
    asked: dict[str, int]
    failed: list[str]


def wanted(result: dict, db, cache: Net) -> Wanted:
    """What the scan lacks of the licenses and the dependencies of its Maven components, and ``cache`` (offline) does not
    answer. An artifact counts as public when ``db``, the local copy of Maven Central's index, lists it and it is not in
    a group that the scan was told is the deliverer's own: earlier versions have some of those in their results."""
    artifacts, not_public = {}, []
    own = result["options"].get("first_party_groups", ())
    for component in result["components"]:
        if component["ecosystem"] != "maven" or in_groups(component["name"].split(":", 1)[0], own):
            continue
        name = f"{component['name']}:{component['version']}"
        license_ = component.get("license")
        needs = [need for need, lacking in (
            (LICENSE, license_ and license_["family"] == UNKNOWN and not license_["source"]),
            (POM, lacks_published_pom(component))) if lacking]
        group, artifact, version = coordinate = (*component["name"].split(":", 1), component["version"])
        if not (needs := [need for need in needs if _not_answered(cache, coordinate, need)]):
            continue
        if maven.COORDINATE.fullmatch(name) and version in db.maven_versions(group, artifact):
            artifacts[name] = needs
        else:
            not_public.append(name)
    return Wanted(artifacts, not_public)


def _not_answered(cache: Net, coordinate: tuple[str, str, str], need: str) -> bool:
    return isinstance(_answer(cache, coordinate, need), NetError)


def _answer(net: Net, coordinate: tuple[str, str, str], need: str):
    """What a scan gets: the license, the POM, None when there is none, or the error."""
    try:
        return ASKED[need](net, coordinate)
    except NetError as error:
        return error


def written(artifacts: dict[str, list[str]], version: str) -> str:
    return "".join([
        f"# Maven artifacts whose license or published POM an offline scan could not look up (binwitness {version}).\n",
        "# Maven Central's public index lists each of them. Delete the lines that are not to leave this machine.\n",
        "# On a machine with internet access: binwitness cache fetch FILE -o DIRECTORY\n",
        *(f"{name} {' '.join(needs)}\n" for name, needs in sorted(artifacts.items()))])


def read(text: str) -> dict[str, list[str]]:
    """The artifacts of a list. Raises ValueError for a line that is something else: nothing is sent then."""
    out: dict[str, list[str]] = {}
    for number, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        # Whoever looked the list over has to have seen what is in it: some of these end a line, or hide one.
        if any(unicodedata.category(character) in ("Cc", "Cf", "Zl", "Zp") and character != "\t" for character in line):
            raise ValueError(f"line {number} has a character in it that cannot be seen: {line.strip()[:80]!a}")
        name, *needs = line.split("#", 1)[0].split() or [""]
        if not name:
            continue
        if not maven.COORDINATE.fullmatch(name) or not set(needs) <= ASKED.keys():
            raise ValueError(f"line {number} is not groupId:artifactId:version, with {LICENSE} or {POM} after it or neither: "
                             f"{line.strip()[:80]!r}")
        # Without either word, as somebody may write it by hand, both.
        out[name] = [need for need in ASKED if need in {*out.get(name, ()), *(needs or ASKED)}]
    return out


def fetch(artifacts: dict[str, list[str]], net: Net, workers: int,
          counting: Callable[[Callable, int], Callable] = lambda function, total: function) -> Fetched:
    """Puts the answers in ``net``'s cache, and reads each from there as an offline scan will. Whoever gives the list has looked it
    over: what is in it is asked for as it is."""
    record = outgoing.Record()
    for name in artifacts:
        name, _, version = name.rpartition(":")
        record.public.tell([(EVERYBODY, name), (EVERYBODY, name, version)])
    record.public.settle()
    with outgoing.recorded(record):
        return _fetched(artifacts, net, workers, counting)


def _fetched(artifacts: dict[str, list[str]], net: Net, workers: int, counting: Callable[[Callable, int], Callable]) -> Fetched:
    kept = Net(cache_dir=net.cache_dir, offline=True, mirrors=net.mirrors)

    def ask(cache):
        # One after the other for one artifact: both may ask for the same POM.
        return lambda name: [_answer(cache, tuple(name.split(":")), need) for need in artifacts[name]]

    answers_of = dict(zip(artifacts, map_parallel(counting(ask(net), len(artifacts)), artifacts, workers)))
    # A scan goes on when its cache cannot be written; here the cache is all there is to show for it. It is read once
    # nothing is written any more, and has to say the same: an older answer may still be there.
    kept_of = dict(zip(artifacts, map_parallel(ask(kept), artifacts, workers)))
    found, asked, failed = dict.fromkeys(ASKED, 0), dict.fromkeys(ASKED, 0), []
    for name, needs in artifacts.items():
        for need, answer, there in zip(needs, answers_of[name], kept_of[name]):
            asked[need] += 1
            if isinstance(answer, NetError):
                failed.append(str(answer))
            elif isinstance(there, NetError) or there != answer:
                failed.append(f"the answer for {name} could not be written to {net.cache_dir}")
            else:
                found[need] += answer is not None
    return Fetched(found, asked, failed)
