"""What to change, in the order to do it in: one step for a component, for a release family or for the host of what is packed into
it. The table (upgrades.csv), the summary and the MCP server's upgrade_plan are all made of these steps."""
from __future__ import annotations

import functools
from collections.abc import Callable, Iterable
from urllib.parse import unquote

from binwitness import upgrades
from binwitness.tree import brought_in
from binwitness.versions import compare
from binwitness.vulns import SEVERITIES, severity_word
from binwitness.wording import beside, said, stored

HOST = "change the host"
LEFT_BEHIND = "left-behind"
LEFT_BEHIND_TEXT = ("the other artifacts of its release family go on without it: see whether what it does went into another of them, "
                    "and replace or remove it")
PRODUCT_TEXT = {
    "upgrade": "a later version on the same line is outside every version range that NVD has of this product",
    "upgrade-across-major": "only a version on a later line is outside more of the version ranges that NVD has of this product",
    "partial": "the best version that NVD's ranges tell of on this line is still inside some of them, and no later line does better",
    "not-known": "NVD's version ranges name no later version that fewer of them cover: ask who publishes the product",
}
PRODUCT_CAVEAT = ("read from NVD's version ranges alone: whether such a version was published, and for this edition of the product, was "
                  "not checked")
ITSELF_CAVEAT = ("{n} of the records names this very version and no range: a patch that leaves the version number as it is may have "
                 "the fix, which NVD does not say",
                 "{n} of the records name this very version and no range: a patch that leaves the version number as it is may have "
                 "the fix, which NVD does not say")
LATER_CAVEAT = "NVD names the last version that is affected and none that has the fix: take the first release after it that there is"
_ACTIONS = {"remove-malicious": "remove", "no-published-fix": "replace or remove", LEFT_BEHIND: "replace or remove",
            "not-known": "ask the publisher"}
HEADLINES = {"upgrade": "upgrade {what}", "remove": "remove {what}", "replace or remove": "replace or remove {what}",
             "ask the publisher": "ask the publisher {what}"}
_KEPT = ("same_line", "alternatives", "target_package", "same_coordinates", "osv_fixed", "via_alias", "fix_versions_not_published",
         "fixed_elsewhere", "lower_fixed_versions")


def rank(severity: str | None) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def families_of(result: dict) -> dict[str, dict]:
    return {f["family"]: f for f in result.get("upgrade_families") or []}


def target_text(upgrade: dict) -> str:
    """The target, and the variant builds that do equally well (33.7.2-android or 33.7.2-jre)."""
    if upgrade.get("later_than"):       # of a product that NVD's ranges are read for
        return said("a version later than {version}", version=upgrade["later_than"])
    return beside([upgrade["target"], *upgrade.get("alternatives", [])], " or ")


def _outcome(block: dict) -> str:
    verdict = said(upgrades.VERDICT_NAMES[block["verdict"]])
    if not block.get("target"):
        return verdict
    text = said("{verdict} {target}", verdict=verdict, target=_with_its_package(block))
    return said("{what} ({n} remain)", what=text, n=len(block["remaining"])) if block["remaining"] else text


def _with_its_package(block: dict) -> str:
    return beside([block["target_package"], target_text(block)], " ") if block.get("target_package") else target_text(block)


def upgrade_text(upgrade: dict) -> str:
    """upgrade-across-major 6.2.19 (2 remain); of a component that its release family leaves behind, that too."""
    behind = next((c for c in upgrade["caveats"] if c["code"] == LEFT_BEHIND), None)
    return said("{what} (left behind by {family})", what=_outcome(upgrade), family=behind["family"]) if behind else _outcome(upgrade)


def family_text(family: dict) -> str:
    """org.springframework@5.3.4 (9 artifacts): upgrade-across-major 6.2.19"""
    return said("{what}: {outcome}", what=subject(family), outcome=_outcome(family))


def advice_text(component: dict, family: dict | None) -> str:
    """A family member moves with its family: the family's advice comes first, so that a reader of this
    alone does not upgrade spring-web and spring-core to different versions."""
    own = upgrade_text(component["upgrade"]) if component.get("upgrade") else ""
    if not family:
        return own
    together = said("{what} with its family", what=_outcome(family))
    return said("{what} (alone: {own})", what=together, own=own) if own else together


def crossing(ecosystem: str, version: str, target: str | None) -> dict | None:
    """The release lines that a target is on another one of, and how many major versions later it is: the next one after a
    package's 10.x may be 12.x, and a 0.21 of npm's goes to 0.30 without any."""
    if not target:
        return None
    lines = [upgrades.line_of(ecosystem, v) for v in (version, target)]
    if lines[0] == lines[1]:
        return None
    first, last = (line[0] if isinstance(line, tuple) and isinstance(line[0], int) else None for line in lines)
    return {"from": _line_text(lines[0]), "to": _line_text(lines[1]),
            "majors": last - first if first is not None and last is not None and last >= first else None}


def _line_text(line) -> str:
    if not isinstance(line, tuple):
        return said("calendar versions")
    if isinstance(line[0], str):        # a Python epoch, and the line within it
        return beside([line[0], _line_text(line[1])], "")
    return ".".join(map(str, line)) + ".x"


def crossing_text(crossed: dict | None) -> str:
    """5.x to 7.x, 2 major versions later"""
    if not crossed:
        return ""
    lines = said("{first} to {last}", first=crossed["from"], last=crossed["to"])
    return said(("{lines}, {n} major version later", "{lines}, {n} major versions later"), lines=lines, n=crossed["majors"]) if crossed["majors"] else lines


def fixed_under(component: dict, ident: str) -> str:
    """org.apache.logging.log4j:log4j-core 2.17.1: which other coordinates the advisory of a finding names a fixed version of, where it names
    none of the component's own."""
    return beside(beside([other["package"], beside(other["fixed"][ident], ", ")], " ")
                  for other in (component.get("upgrade") or {}).get("fixed_elsewhere") or () if ident in other["fixed"])


NOT_A_REPLACEMENT = "no fixed version is named for these coordinates, but one for others ({others}); whether that can take the place of this one was not checked"


def why_remaining(ids: list[str], members: list[dict], table: dict, block: dict) -> list[dict]:
    """The findings left at the target, by why no version that could be the target is without them. In a family it is for the members
    that keep one: the fixed version of another says nothing of them."""
    kept = {one["component"]: one["remaining"] for one in block.get("per_member") or ()}
    passed_over = {ident for c in block["caveats"] if c["code"] == "line-not-named" for ident in c["ids"].split(", ")}
    unread = {ident for c in block["caveats"] if c["code"] == "range-unreadable" for ident in c["ids"].split(", ")}
    absent = {(x["id"], x["fixed"]) for c in members for x in (c.get("upgrade") or {}).get("fix_versions_not_published") or ()}
    why: dict[str, list[str]] = {}
    for ident in ids:
        affects = (table.get(ident) or {}).get("affects") or {}
        holders = [c for c in members if ident in kept.get(c["purl"], ids)]
        named = list(dict.fromkeys(f for c in holders for f in (affects.get(c["purl"]) or {}).get("fixed") or ()
                                   if compare(c["ecosystem"], f, c["version"]) > 0))
        published = [f for f in named if (ident, f) not in absent]
        by_the_index = any(upgrades.by_the_index(c["upgrade"]) for c in holders if c.get("upgrade"))
        if ident in unread:
            reason = said("its version range could not be read")
        elif ident in passed_over:
            reason = said("nothing says that the target has the fix")
        elif published:
            reason = said("fixed in {versions}, and no version that could be taken leaves out more in all", versions=published)
        elif named and by_the_index:
            reason = said("the fixed version named, {versions}, is not in the local hash index, which does not tell whether it was published", versions=named)
        elif named:
            reason = said("the fixed version named, {versions}, was not published", versions=named)
        elif others := beside(dict.fromkeys(filter(None, (fixed_under(c, ident) for c in holders)))):
            reason = said(NOT_A_REPLACEMENT, others=others)
        else:
            reason = said("no fixed version is named")
        why.setdefault(reason, []).append(ident)
    return [{"reason": reason, "ids": found} for reason, found in why.items()]


def _other_ways(block: dict, table: dict) -> dict:
    """The better known of the smaller choices, with the worst severity that is left with each. Results of versions before 1.18.0 say that
    only of what the version in use has as well."""
    ways = {}
    for key in ("same_line", "with_all_members"):
        if found := block.get(key):
            left = [*found["remaining"], *found["introduced"]]
            if all(ident in table for ident in left):
                found = {**found, **upgrades.severity_left(table[ident]["severity"] for ident in left)}
            ways[key] = found
    return ways


def _that_leave_behind(family: dict, last: str) -> list[str]:
    """The versions offered to a family that come after the last release of an artifact of it."""
    offered = [family["target"], *family.get("alternatives", ()), (family.get("same_line") or {}).get("target")]
    return [target for target in dict.fromkeys(offered) if target and compare("maven", target, last) > 0]


def _with_a_path(ids: Iterable[str], members: list[dict], table: dict) -> int | None:
    """How many of the findings have a potential path from the application; None where none was looked for."""
    found = {}
    for ident in ids:
        for c in members:
            of_it = (((table.get(ident) or {}).get("affects") or {}).get(c["purl"]) or {}).get("reachability") or {}
            if of_it.get("finding") in ("potential_path", "no_path_found"):
                found[ident] = found.get(ident, False) or of_it["finding"] == "potential_path"
    return sum(found.values()) if found else None


def _findings(ids: list[str], members: list[dict], table: dict) -> dict:
    known = [table[k] for k in ids if k in table]
    return {"worst_severity": min((x["severity"] for x in known), key=rank, default=None),
            # KEV may have the CVE without the day it was added.
            "known_exploited": any(x["kev_date_added"] is not None for x in known),
            "with_potential_path": _with_a_path(ids, members, table)}


def plan(result: dict, threshold: int = len(SEVERITIES)) -> tuple[list[dict], list[dict]]:
    """The steps in the order to take them, and what no advice could be worked out for. ``threshold``: the rank of the least
    severity that a step has to have a finding of."""
    if not result["options"].get("upgrades"):
        return [], []
    table, families = result["vulnerabilities"], families_of(result)
    named = {c["purl"]: c for c in result["components"]}
    placed: list[tuple[tuple, dict]] = []
    hosts: dict[str, list[tuple[dict, dict]]] = {}
    unchecked_in: dict[str, list[tuple[dict, list[str]]]] = {}
    not_checked: list[dict] = []

    def enough(found: dict) -> bool:
        return threshold >= len(SEVERITIES) or rank(found["worst_severity"]) <= threshold

    def place(step: dict, name: str, after: tuple = ()) -> tuple:
        key = after or (step["action"] != "remove", not step["known_exploited"], rank(step["worst_severity"]), name)
        placed.append(((*key, name) if after else key, step))
        return key

    for family in families.values():
        members = [named[purl] for purl in family["members"] if purl in named]
        # What only another coordinate of a member's file has advisories for is in neither, and is a finding like the rest.
        via = [x for c in members for x in (c.get("upgrade") or {}).get("via_alias") or ()]
        elsewhere = {"via_alias": via} if via else {}
        ids = list(dict.fromkeys([*family["clears"], *family["remaining"], *(x["id"] for x in via)]))
        found = _findings(ids, members, table)
        if not enough(found):
            continue
        if family["verdict"] == "unverified":
            not_checked.append({"family": family["family"], "reason": _reason(family), "findings": ids, **found, **elsewhere})
            continue
        step = {"action": _ACTIONS.get(family["verdict"], "upgrade"), "family": family["family"],
                "members": family["members"], "version": family["version"], "verdict": family["verdict"],
                "meaning": upgrades.meaning_of(family["verdict"], "maven", family["version"], family["target"]), "target": family["target"],
                "clears": family["clears"], "remaining": family["remaining"],
                "introduced": family["introduced"], **found,
                "caveats": [upgrades.caveat_text(x, family.get("with_all_members")) for x in family["caveats"]],
                # A member with no target of its own and nothing left at the family's target adds only bulk.
                "per_member": [m for m in family["per_member"] if m["own_target"] or m["remaining"] or m["introduced"]], **elsewhere}
        step |= {key: family[key] for key in ("alternatives", "left_behind", "lower_fixed_versions") if family.get(key)} | _other_ways(family, table)
        if crossed := crossing("maven", family["version"], family["target"]):
            step["crosses"] = crossed
        if family["remaining"]:
            step["why_remaining"] = why_remaining(family["remaining"], members, table, family)
        if builds := [{"component": c["purl"], "in": found_in} for c in members if (found_in := upgrades.hosts_of(c, named)[1])]:
            step["merged_into"] = builds
            step["caveats"].insert(0, upgrades.caveat("merged-into-a-build", hosts=list(dict.fromkeys(host for one in builds for host in one["in"])))["text"])
        key = place(step, family["family"])
        for entry in family.get("left_behind") or ():
            left = named.get(entry["component"])
            if left and not left.get("upgrade"):
                place({"action": _ACTIONS[LEFT_BEHIND], "component": left["purl"], "ecosystem": left["ecosystem"], "version": left["version"],
                       "confidence": left["confidence"], "verdict": LEFT_BEHIND, "meaning": said(LEFT_BEHIND_TEXT), "target": None, "clears": [],
                       "remaining": [], "introduced": [], "worst_severity": None, "known_exploited": False, "with_potential_path": None,
                       "caveats": [upgrades.caveat(LEFT_BEHIND, family=family["family"], target=family["target"],
                                                   last=entry["last_version"])["text"]],
                       "only_if": {"family": family["family"], "targets": _that_leave_behind(family, entry["last_version"])}}, left["purl"], key)
    for c in sorted(result["components"], key=lambda c: c["purl"]):
        block = c.get("upgrade")
        published, builds = upgrades.hosts_of(c, named)
        # What moves with its family is a step of its own only in what somebody else packed it into.
        with_family = c.get("upgrade_family") in families
        if not block or with_family and not published:
            continue
        # What only another coordinate of the file has advisories for is in neither, and is a finding like the rest.
        ids = list(dict.fromkeys([*block["clears"], *block["remaining"], *(x["id"] for x in block.get("via_alias") or [])]))
        found = _findings(ids, [c], table)
        if not enough(found):
            continue
        if block["verdict"] == "unverified":
            not_checked.append({"component": c["purl"], "confidence": c["confidence"], "reason": _reason(block),
                                "osv_fixed": block.get("osv_fixed"), "findings": ids, **found,
                                **({"via_alias": block["via_alias"]} if block.get("via_alias") else {})})
            for host in published:
                unchecked_in.setdefault(host, []).append((c, ids))
            continue
        step = {"component": c["purl"], "ecosystem": c["ecosystem"], "version": c["version"], "confidence": c["confidence"],
                "verdict": block["verdict"], "meaning": upgrades.meaning_of(block["verdict"], c["ecosystem"], c["version"], block["target"]),
                "target": block["target"], "clears": block["clears"], "remaining": block["remaining"],
                "introduced": block["introduced"], **found, "caveats": [upgrades.caveat_text(x) for x in block["caveats"]],
                **{key: block[key] for key in _KEPT if block.get(key)}, **_other_ways(block, table)}
        if crossed := crossing(c["ecosystem"], c["version"], block["target"]):
            step["crosses"] = crossed
        if block["remaining"] and block["verdict"] != "remove-malicious":
            step["why_remaining"] = why_remaining(block["remaining"], [c], table, block)
        if (ways := brought_in(c))["paths"]:
            # A path of one is the project's own requirement, which "direct" says.
            longer = [way for way in ways["paths"] if len(way) > 1]
            step["brought_in_by"] = {"direct": ways["direct"], "paths": [" > ".join(way) for way in longer[:3]],
                                     "total": ways["total"] - len(ways["paths"]) + len(longer)}
        for host in published:
            hosts.setdefault(host, []).append((c, step))
        if not published or builds and not with_family:
            place({"action": _ACTIONS.get(block["verdict"], "upgrade"), **step, **({"merged_into": [{"component": c["purl"], "in": builds}]} if builds else {})}, c["purl"])
    for host, bundled in hosts.items():
        own, unchecked = named.get(host) or {}, unchecked_in.get(host, ())
        ids = dict.fromkeys([*(ident for c, _ in bundled for ident in c["vulnerabilities"]), *(ident for _, found in unchecked for ident in found)])
        # One of them may keep, or bring in, what another is rid of; and what one without advice has is not known to go.
        after = dict.fromkeys([*(ident for key in ("remaining", "introduced") for _, step in bundled for ident in step[key]),
                               *(ident for _, found in unchecked for ident in found)])
        place({"action": HOST, "host": host, "bundled": [step for _, step in bundled],
               # What a release of the host with each of them at its target would bring.
               "clears": [ident for ident in dict.fromkeys(i for _, step in bundled for i in step["clears"]) if ident not in after],
               "remaining": [ident for ident in after if ident in ids], "introduced": [ident for ident in after if ident not in ids],
               "host_upgrade": advice_text(own, families.get(own.get("upgrade_family"))) or None if own else None,
               **_findings(list(ids), [c for c, _ in (*bundled, *unchecked)], table),
               **({"why_remaining": [{"reason": said("no version of {name}, which is inside as well, could be checked", name=name_of(c["purl"])),
                                      "ids": found} for c, found in unchecked]} if unchecked else {}),
               "meaning": upgrades.caveat("embedded-in-host", hosts=host)["text"]}, host)
    for one in result.get("products") or ():
        if step := _of_a_product(one):
            if enough(step):
                place(step, step["product"])
    steps = [step for _, step in sorted(placed, key=lambda pair: pair[0])]
    numbers = {step["family"]: number for number, step in enumerate(steps, 1) if "family" in step}
    for step in steps:
        if "only_if" in step:
            step["only_if"] = {"step": numbers[step["only_if"]["family"]], **step["only_if"]}
    return steps, not_checked


def _reason(block: dict) -> str | None:
    return stored(block, "reason") if block.get("reason") else None


def _of_a_product(one: dict) -> dict | None:
    """A step for what the user named as a product of NVD's, whose version is weighed by NVD's ranges."""
    block = one.get("upgrade")      # not in the results of versions before 1.17.0
    if not block:
        return None
    entries = {entry["id"]: entry for entry in one["vulnerabilities"]}
    caveats = [said(LATER_CAVEAT)] if block.get("later_than") else []
    if itself := block.get("named_by_itself"):
        caveats.append(said(ITSELF_CAVEAT, n=itself))
    if block["verdict"] != "not-known":
        caveats.append(said(PRODUCT_CAVEAT))
    step = {"action": _ACTIONS.get(block["verdict"], "upgrade"), "product": one["product"], "version": one["version"],
            "verdict": block["verdict"], "meaning": said(PRODUCT_TEXT[block["verdict"]]), "target": block["target"],
            "clears": block["clears"], "remaining": block["remaining"], "introduced": block["introduced"],
            **_findings(list(entries), [], entries), "caveats": caveats,
            **({"later_than": block["later_than"]} if block.get("later_than") else {}), **_other_ways(block, entries)}
    if block.get("why_remaining"):
        step["why_remaining"] = [{"reason": stored(why, "reason"), "ids": why["ids"]} for why in block["why_remaining"]]
    if crossed := crossing("", one["version"], block["target"] or block.get("later_than")):
        step["crosses"] = crossed
    return step


def name_of(label: str) -> str:
    """org.springframework:spring-web 5.3.4, of its purl; what is none is left as it is."""
    if not label.startswith("pkg:"):
        return label
    name, _, version = label.partition("/")[2].rpartition("@")
    return unquote(name.replace("/", ":", 1) if label.startswith("pkg:maven/") else name) + f" {unquote(version)}"


def subject(step: dict) -> str:
    """What a step changes, or what no advice could be worked out for."""
    if "family" in step:
        many = len(step.get("members") or ())
        return said(("{family} ({n} artifact)", "{family} ({n} artifacts)"), family=step["family"], n=many) if many else step["family"]
    if "product" in step:
        return f"{step['product']} {step['version']}"
    return name_of(step.get("host") or step["component"])


def only_if(step: dict) -> str:
    """Of a step that nothing but the target of another one calls for."""
    condition = step.get("only_if")
    return said("only if step {step} goes to {targets}", step=condition["step"], targets=beside(condition["targets"], " or ")) if condition else ""


def severity_text(found: dict) -> str:
    """How bad what a version leaves is; "" where that is not known, and where nothing is left."""
    worst, unrated = found.get("worst_severity_left"), found.get("unrated_left")
    if not worst:
        return ""
    if worst == "UNKNOWN":
        return said("the severity of what is left is not known")
    if unrated:
        return said("the worst left is {severity}, and the severity of {n} is not known", severity=severity_word(worst), n=unrated)
    return said("the worst left is {severity}", severity=severity_word(worst))


def other_ways(step: dict, listed: Callable[[list[str]], str] = functools.partial(beside, between=", ")) -> list[tuple[str, str]]:
    """What else could be done than what a step says: for which artifacts, and what that leaves."""
    many, behind = len(step.get("members") or ()), len(step.get("left_behind") or ())
    here = said("this product" if "product" in step else "this component") if "product" in step or not many else said(
        ("this artifact", "these {n} artifacts"), n=many)
    out = []
    for key, label, whom in (("same_line", said("On the same line"), here),
                             ("with_all_members", said("As one family"), said("all {all} artifacts, with the {behind} that would be left behind",
                                                                              all=many + behind, behind=behind))):
        if found := step.get(key):
            told = [said("clears {n}", n=len(found["clears"]))]
            if found["remaining"]:
                told.append(said(("{n} remains ({ids})", "{n} remain ({ids})"), n=len(found["remaining"]), ids=listed(found["remaining"])))
            if found.get("introduced"):
                told.append(said("{n} brought in ({ids})", n=len(found["introduced"]), ids=listed(found["introduced"])))
            told.append((severity_text(found) or said("the worst severity left is not known")) if len(told) > 1 else said("nothing remains"))
            out.append((label, said("{target} for {whom}: {outcome}; compatibility not assessed", target=target_text(found), whom=whom,
                                    outcome=beside(told, ", "))))
    return out


def _what(step: dict) -> str:
    """What a step changes, and where that is merged into something."""
    many = list(dict.fromkeys(host for one in step.get("merged_into") or () for host in one["in"]))
    if not many:
        return subject(step)
    if len(many) == 1:
        return said("{what} in {host}", what=subject(step), host=name_of(many[0]))
    return said("{what} in {host} and {n} more", what=subject(step), host=name_of(many[0]), n=len(many) - 1)


def headline(step: dict) -> str:
    """upgrade org.springframework@5.3.4 (9 artifacts) to 6.2.19 (5.x to 6.x, 1 major version later)"""
    if step["action"] == HOST:
        inside, more = beside([subject(one) for one in step["bundled"][:3]], ", "), len(step["bundled"]) - 3
        if more > 0:
            return said("change the host {host}: {inside} and {n} more inside", host=subject(step), inside=inside, n=more)
        return said("change the host {host}: {inside} inside", host=subject(step), inside=inside)
    text = said(HEADLINES[step["action"]], what=_what(step))
    if not step["target"] and not step.get("later_than"):
        return text
    text = said("{step} to {target}", step=text, target=_with_its_package(step))
    return said("{step} ({crossed})", step=text, crossed=crossing_text(step["crosses"])) if step.get("crosses") else text


def step_text(step: dict) -> str:
    """One line on a step: what to change, what that does to its findings, and how bad these are."""
    counts = [said("clears {n}", n=len(step["clears"]))] if step["clears"] else []
    counts += [said("brings in {n}", n=len(step["introduced"]))] if step["introduced"] else []
    counts += [said(("{n} remains", "{n} remain"), n=len(step["remaining"]))] if step["remaining"] else []
    flags = [severity_word(step["worst_severity"])] if step["worst_severity"] else []
    flags += [said("known exploited")] if step["known_exploited"] else []
    flags += [said("{n} with a potential path", n=step["with_potential_path"])] if step["with_potential_path"] else []
    return beside([headline(step), *(beside(part, ", ") for part in (counts, flags) if part)])
