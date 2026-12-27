"""What to do about one finding in one component, as the steps of the upgrade plan have it: for whoever is told of the finding and not of
the plan, as in the log of a gate.

Never the version that the advisory names as fixed by itself: it may not be published, bring in worse, or be of another package."""
from __future__ import annotations

from collections import defaultdict

from binwitness.plan import HOST, LEFT_BEHIND, families_of, headline, name_of, plan, target_text, why_remaining
from binwitness.uncovered import first_few

NOT_LOOKED_FOR = "not-looked-for"
NOT_VERIFIED = "not-verified"
REMOVE = "remove-malicious"
CLEARED = "cleared-by-the-upgrade"
STAYS = "stays-after-the-upgrade"
NO_FIX = "no-version-to-upgrade-to"
IN_A_HOST = "change-the-host"
ANOTHER_COORDINATE = "named-for-another-coordinate"


class Remedies:
    """Of one result; made once, as it takes the whole plan. ``table``: how the file with the steps is called."""

    def __init__(self, result: dict, table: str = "upgrades.csv"):
        self.table = table
        self.looked_for = bool(result["options"].get("upgrades"))
        self.findings = result["vulnerabilities"]
        self.families = families_of(result)
        self.named = {item["purl"]: item for item in result["components"]}
        steps, not_checked = plan(result)
        self.steps: dict[str, list[tuple[int, dict, dict]]] = defaultdict(list)
        self.of_family: dict[str, int] = {}
        for number, step in enumerate(steps, 1):
            if "family" in step:
                self.of_family[step["family"]] = number
            for purl in (step["component"],) if "component" in step else step.get("members", ()):
                self.steps[purl].append((number, step, step))
            for part in step.get("bundled", ()):
                self.steps[part["component"]].append((number, step, part))
        self.reasons: dict[str, list[str | None]] = defaultdict(list)
        for entry in not_checked:
            for purl in (entry["component"],) if "component" in entry else self.families[entry["family"]]["members"]:
                self.reasons[purl].append(entry.get("reason"))

    def of(self, ident: str, purl: str) -> list[dict]:
        """An entry for each step that is about the finding, and one for each place without a step: what is merged into a jar of one's own
        and packed into a published one takes both."""
        if not self.looked_for:
            return [_entry(purl, NOT_LOOKED_FOR, "not looked for (--no-upgrades)")]
        for one in (self.named[purl].get("upgrade") or {}).get("via_alias") or ():
            if one["id"] == ident:
                fixed = f"fixed there in {', '.join(one['fixed'])}" if one["fixed"] else "no fixed version is named"
                known = f"the finding is known only for {one['via']}, which the same file is published as ({fixed})"
                return [_entry(purl, ANOTHER_COORDINATE, f"{known}: whether a version of {self._package(purl)} is rid of it was not checked",
                               f"{known}; versions of this one were not checked")]
        return [*(self._told(ident, purl, *there) for there in self.steps[purl]), *(
            _entry(purl, NOT_VERIFIED, "not known: no version could be checked" + (f" ({reason})" if reason else ""), "not known")
            for reason in self.reasons[purl])] or [
            _entry(purl, NOT_VERIFIED, f"not known: {self.table} has no step for it", "not known")]

    def _package(self, purl: str) -> str:
        return self.named[purl]["name"]

    def _told(self, ident: str, purl: str, number: int, step: dict, part: dict) -> dict:
        inside = f"it is packed into {name_of(step['host'])}" if step["action"] == HOST else ""
        remaining, introduced = self._left(purl, part)
        # A family's own names the versions that are fixed for any of its members.
        reasons = why_remaining([ident], [self.named[purl]], self.findings, self.families[part["family"]]) if "family" in part and ident in remaining \
            else part.get("why_remaining") or ()
        why = next((f": {one['reason']}" for one in reasons if ident in one["ids"]), "")
        target = part["target"] if ident not in remaining else None
        new_name = part.get("target_package") or self._package(purl)
        packed, reason, instead = f"{inside}, and " if inside else "", "", ""
        if part.get("verdict") == "remove-malicious":
            code, what = REMOVE, "a malicious package: remove it" + (f"; {inside}, which has to go as well unless it has a release without it" if inside else "")
        elif not part["target"]:
            code, what, reason, instead = NO_FIX, f"{packed}no version of {new_name} is better", why, f"; replace or remove {'that' if inside else 'it'}"
        elif not target:
            code, what, reason = STAYS, f"{packed}the finding is still there at the version to upgrade to, {target_text(part)}", why
        elif inside:
            code, what, reason = IN_A_HOST, f"{inside}: take a release of that with {new_name} {target_text(part)} inside", ", and scan that release"
        else:
            code, what = CLEARED, f"{headline(step)}, which clears it" + (f" and brings in {first_few(introduced)}" if introduced else "")
        return _entry(purl, code, f"{what}{reason}{instead} (step {number} of {self.table}{self._left_behind(purl)})", f"{what}{instead} (step {number})",
                      step=number, target=target, **({"host": step["host"]} if inside else {}))

    def _left(self, purl: str, part: dict) -> tuple[list[str], list[str]]:
        """What the component has at the target: in a family, one may keep what another is rid of."""
        of_it = next((one for one in self.families[part["family"]].get("per_member") or () if one["component"] == purl), part) \
            if "family" in part else part
        return of_it["remaining"], of_it["introduced"]

    def _left_behind(self, purl: str) -> str:
        family = next((one.get("family") for one in (self.named[purl].get("upgrade") or {}).get("caveats", ()) if one["code"] == LEFT_BEHIND), None)
        return f"; step {self.of_family[family]} leaves it behind" if family in self.of_family else ""


class Entry(dict):
    """As the files have it. ``in_short``: the same without the reasons, for a line that has no room. No name and no version is left out of
    it: whoever has only the line has to see what to change, and to what."""

    def __init__(self, in_short: str, **fields):
        super().__init__(fields)
        self.in_short = in_short


def _entry(purl: str, code: str, text: str, in_short: str | None = None, step: int | None = None, target: str | None = None, **more) -> Entry:
    return Entry(in_short or text, component=purl, code=code, step=step, target=target, text=text, **more)


def in_words(entries: list[dict]) -> str:
    return "; and ".join(entry["text"] for entry in entries)


def in_short(entries: list[Entry]) -> str:
    return "; and ".join(dict.fromkeys(entry.in_short for entry in entries))
