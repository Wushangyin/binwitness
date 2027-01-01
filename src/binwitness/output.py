"""Result files: native JSON, CycloneDX 1.5 and SPDX 2.3 SBOMs, CSV tables, terminal summary."""
from __future__ import annotations

import csv
import functools
import json
import re
import uuid
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

from binwitness import __version__, coverage, dependencies, outgoing, products, reachability, registries, source_only, uncovered, upgrades, vulns
from binwitness.licenses import is_spdx_expression, spdx_id
from binwitness.nvd import LEFT_OUT, NOT_TOLD
from binwitness.scan import CONFIDENCE, HASH_INDEX_MISSING, OFFLINE_UNKNOWN, dev_only, known_by_a_trace, scopes_of, trace_only
from binwitness.plan import HOST, advice_text, crossing, crossing_text, families_of, family_text, name_of, only_if, other_ways, plan, step_text, target_text, upgrade_text
from binwitness.tree import brought_in
from binwitness.versions import compare
from binwitness.vulns import SEVERITIES
from binwitness.wording import beside, lines_shown, said

_TECHNIQUE = {"exact": ("hash-comparison", 1.0), "content": ("hash-comparison", 0.9),
              "declared": ("manifest-analysis", 0.7), "trace": ("binary-analysis", 0.5)}
_SCOPE = {"runtime": "required", "dev": "excluded"}


def write_all(result: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / "binwitness.json", out_dir / "sbom.cdx.json", out_dir / "components.csv",
             out_dir / "vulnerabilities.csv", out_dir / "candidates.csv", out_dir / "sbom.spdx.json", out_dir / "upgrades.csv"]
    # All three made before any is written: one that cannot be made leaves no file that looks like a result.
    documents = {0: result, 1: cyclonedx(result), 5: spdx(result)}
    for index, document in documents.items():
        paths[index].write_text(json.dumps(document, ensure_ascii=False, indent=1), "utf-8")
    components_csv(result, paths[2])
    vulnerabilities_csv(result, paths[3])
    candidates_csv(result, paths[4])
    upgrades_csv(result, paths[6])
    return paths


# What a spreadsheet takes for the start of a formula. A scoped npm name (@babel/core) is left as it is: it
# calls nothing, and a table read by a program should give the name as it is.
_FORMULA = re.compile(r"^[=+\-\t\r]|^@(?![\w.~-]+/[\w.~-]+$)")


class _Sheet:
    """A CSV writer whose cells a spreadsheet shows and does not run: file names, summaries and package names
    come from the delivery and from advisories, and a cell that starts as a formula is one to Excel."""

    def __init__(self, handle):
        self._writer = csv.writer(handle)

    def writerow(self, row):
        self._writer.writerow(["'" + cell if isinstance(cell, str) and _FORMULA.match(cell) else cell
                               for cell in row])

    def writerows(self, rows):
        for row in rows:
            self.writerow(row)


def cyclonedx(result: dict) -> dict:
    components = []
    refs: dict[str, list[str]] = {}
    file_refs: dict[str, str] = {}  # SHA-1 -> bom-ref, for the dependency graph
    merged_refs: dict[str, str] = {}    # purl -> bom-ref of what of a component is merged into jars
    families = families_of(result)
    for c in result["components"]:
        group, name = c["name"].split(":", 1) if c["ecosystem"] == "maven" else ("", c["name"])
        technique, confidence = _TECHNIQUE[c["confidence"]]
        entry = {"type": "library", "bom-ref": c["purl"], "name": name, "version": c["version"], "purl": c["purl"]}
        if group:
            entry["group"] = group
        if c["scope"] in _SCOPE:
            entry["scope"] = _SCOPE[c["scope"]]
        license_ = c.get("license") or {}
        if license_.get("expressions"):
            # CycloneDX takes one expression; several are alternatives, as in the SPDX document.
            stated = list(dict.fromkeys(license_["expressions"]))
            if all(is_spdx_expression(text, any_id=license_.get("source") == "deps.dev") for text in stated):
                entry["licenses"] = [{"expression": stated[0] if len(stated) == 1 else " OR ".join(
                    f"({e})" if re.search(r" (AND|OR) ", e) else e for e in stated)}]
            else:
                entry["licenses"] = [{"license": {"name": text}} for text in stated]
        elif license_.get("names"):
            entry["licenses"] = _license_entries(license_["names"])
        entry["evidence"] = {
            "identity": {"field": "purl", "confidence": confidence,
                         "methods": [{"technique": _TECHNIQUE[e["confidence"]][0],
                                      "confidence": _TECHNIQUE[e["confidence"]][1], "value": e["method"]}
                                     for e in c["evidence"]]},
            "occurrences": [{"location": loc} for loc in c["locations"]],
        }
        properties = [{"name": "binwitness:also-published-as", "value": p}
                      for p in dict.fromkeys(p for f in c["files"] for p in f.get("also_published_as", []))]
        properties += [{"name": "binwitness:contained-in", "value": p} for p in c["contained_in"]]
        if c.get("upgrade"):
            properties.append({"name": "binwitness:upgrade", "value": upgrade_text(c["upgrade"])})
        if c.get("upgrade_family") in families:
            properties.append({"name": "binwitness:upgrade-family",
                               "value": family_text(families[c["upgrade_family"]])})
        if c.get("vulnerabilities_checked") is False:
            properties.append({"name": "binwitness:vulnerabilities", "value": _why_unchecked(c)})
        # One entry per file: a tampered copy and the original share coordinates but not hashes, and a
        # reviewer needs to know which of them was changed.
        for file, locations in (copies := _copies(c)):
            copy = dict(entry)
            if len(copies) > 1:
                copy["evidence"] = {**entry["evidence"], "occurrences": [{"location": loc} for loc in locations]}
            if file:
                if len(c["files"]) > 1:
                    copy["bom-ref"] = f"{c['purl']}#{file['sha1']}"
                copy["hashes"] = _hashes(file)
                extra = [{"name": "binwitness:published", "value": file["published"]}]
                if file.get("not_asked"):
                    extra.append({"name": "binwitness:not-asked", "value": file["not_asked"]})
                if file.get("repository"):
                    extra.append({"name": "binwitness:repository", "value": file["repository"]})
                copy["properties"] = extra + properties
            else:
                if c["files"]:
                    copy["bom-ref"] = f"{c['purl']}#merged"
                merged_refs[c["purl"]] = copy["bom-ref"]
                if properties:
                    copy["properties"] = properties
            refs.setdefault(c["purl"], []).append(copy["bom-ref"])
            if file:
                file_refs[file["sha1"]] = copy["bom-ref"]
            components.append(copy)
    # A file the scan could not name is still part of what was delivered.
    for kind, entries in (("first-party", result["first_party"]), ("unidentified", result["unidentified"])):
        for jar in entries:
            entry = {"type": "file", "bom-ref": f"file:{jar['sha1']}", "name": jar["filename"],
                     "hashes": _hashes(jar), "evidence": {"occurrences": [{"location": loc}
                                                                          for loc in jar["locations"]]},
                     "properties": [{"name": "binwitness:status", "value": kind}]}
            if jar.get("coordinate"):
                entry["properties"].append({"name": "binwitness:declared-coordinate", "value": jar["coordinate"]})
            if jar.get("reason"):
                entry["properties"].append({"name": "binwitness:reason", "value": jar["reason"]})
            if jar.get("hint"):
                entry["properties"].append({"name": "binwitness:manifest-says", "value": jar["hint"]})
            if (jar.get("license") or {}).get("names"):
                entry["licenses"] = _license_entries(jar["license"]["names"])
            file_refs.setdefault(jar["sha1"], entry["bom-ref"])
            components.append(entry)
    vulnerabilities = []
    for v in result["vulnerabilities"].values():
        rating = {"severity": v["severity"].lower() if v["severity"] != "UNKNOWN" else "unknown"}
        if v["cvss_vector"] and v["cvss_vector"].startswith("CVSS:3"):
            rating.update(method="CVSSv31" if v["cvss_vector"].startswith("CVSS:3.1") else "CVSSv3",
                          vector=v["cvss_vector"])
            if v["cvss_score"] is not None:
                rating["score"] = v["cvss_score"]
        entry = {"bom-ref": f"vuln:{v['id']}", "id": v["id"],
                 "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{v['osv_ids'][0]}"},
                 "ratings": [rating], "description": v["summary"],
                 "affects": [{"ref": ref} for purl in v["affects"] for ref in refs.get(purl, [purl])]}
        if v["published"]:
            entry["published"] = v["published"]
        if v["aliases"]:
            entry["references"] = [{"id": a, "source": {"name": "OSV",
                                                         "url": f"https://osv.dev/vulnerability/{a}"}}
                                   for a in v["aliases"]]
        properties = []
        if v["kev_date_added"]:
            properties.append({"name": "binwitness:cisa-kev-date-added", "value": v["kev_date_added"]})
        # Not CycloneDX's analysis (VEX): that states whether the component is exploitable, which this does not.
        for purl, affected in v["affects"].items():
            if affected.get("reachability"):
                properties.append({"name": "binwitness:reachability",
                                   "value": f"{purl}: {reachability.brief(affected['reachability'])}"})
        if properties:
            entry["properties"] = properties
        vulnerabilities.append(entry)
    metadata = {"timestamp": result["finished"],
                "tools": {"components": [{"type": "application", "name": "binwitness", "version": __version__}]}}
    subjects = [_subject(i) for i in result["inputs"]]
    # bom-refs must be unique, and two inputs can share a name (release/app.jar and backup/app.jar).
    for number, subject in enumerate(subjects):
        if any(other["bom-ref"] == subject["bom-ref"] for other in subjects[:number]):
            subject["bom-ref"] += f"#{number + 1}"
    missing = gaps(result)
    if missing:
        metadata["properties"] = [{"name": "binwitness:incomplete", "value": text} for text in missing]
    if len(subjects) == 1:
        metadata["component"] = subjects[0]
    elif subjects:
        metadata["component"] = {"type": "application", "bom-ref": "inputs",
                                 "name": ", ".join(s["name"] for s in subjects), "components": subjects}
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": _dependency_graph(result, file_refs, merged_refs, [s["bom-ref"] for s in subjects],
                                          metadata.get("component", {}).get("bom-ref")),
        "vulnerabilities": vulnerabilities,
    }


def _copies(component: dict) -> list[tuple[dict | None, list[str]]]:
    """What a component has entries for, and where that is: each of its files, and what is merged into jars, which is no file.
    A component that has neither, such as an npm package, has one."""
    files = [(file, file["locations"]) for file in component["files"]]
    if files and not component.get("merged_copies"):
        return files
    at_files = {location for _, locations in files for location in locations}
    return [*files, (None, [location for location in component["locations"] if location not in at_files])]


def _dependency_graph(result: dict, file_refs: dict[str, str], merged_refs: dict[str, str], input_refs: list[str],
                      root: str | None) -> list[dict]:
    """A jar whose dependencies are known is listed, with none when none of them is delivered; a jar whose POM
    could not be read is not, which in CycloneDX means not known. Each input depends on the jars in it that no
    other jar there is found to depend on."""
    graph, found = dependencies.edges(result), dependencies.nodes(result)
    ref_of = file_refs | {node["id"]: merged_refs[node["component"]["purl"]] for node in found if node["merged_into"]}
    needs: dict[str, set[str]] = {}
    for ident, ref in ref_of.items():
        if ident in graph:
            needs.setdefault(ref, set()).update({ref_of[t] for t in graph[ident] if t in ref_of} - {ref})
    out = [{"ref": ref, "dependsOn": sorted(needed)} for ref, needed in needs.items()]
    names = [i["name"] for i in result["inputs"]]
    in_input: dict[int, set[str]] = {}
    merged: dict[str, list[str]] = {}
    for node in found:
        if node["merged_into"]:
            merged.setdefault(node["merged_into"], []).append(node["id"])
        for location in node["locations"]:
            number = dependencies.input_of(location, names)
            if number is not None:
                in_input.setdefault(number, set()).add(node["id"])
    tops = []
    for number, ref in enumerate(input_refs):
        inside = in_input.get(number, set())
        reached = {t for s in inside for each in (s, *merged.get(s, ())) for t in graph.get(each, ())}
        tops.append({"ref": ref, "dependsOn": sorted({file_refs[s] for s in inside - reached if s in file_refs})})
    if root and root not in input_refs:
        tops.insert(0, {"ref": root, "dependsOn": list(input_refs)})
    return tops + out


def spdx(result: dict) -> dict:
    """SPDX 2.3: a package per input and per delivered file (a component found in several different files has
    one per file, and one for its copies in other jars, as in CycloneDX); CONTAINS follows where each was found, DEPENDS_ON the dependency graph.
    Vulnerabilities are advisory references of the packages they affect."""
    names = [i["name"] for i in result["inputs"]]
    packages, relationships, extracted = [], [], {}
    input_ids = []
    for number, described in enumerate(result["inputs"], 1):
        ident = f"SPDXRef-Input-{number}"
        entry = {"SPDXID": ident, "name": described["name"], "downloadLocation": "NOASSERTION",
                 "filesAnalyzed": False, "primaryPackagePurpose": "APPLICATION"}
        if described.get("sha256"):
            entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": described["sha256"]}]
        packages.append(entry)
        input_ids.append(ident)
        relationships.append(_relationship("SPDXRef-DOCUMENT", "DESCRIBES", ident))
    advisories: dict[str, list[dict]] = {}
    for v in result["vulnerabilities"].values():
        for affected in v["affects"]:
            advisories.setdefault(affected, []).append(v)
    by_file, at = {}, {}  # SHA-1 -> SPDXID; location of a file -> SPDXID
    merged = {}           # purl of a component -> SPDXID of what of it is merged into jars
    placed = []  # (SPDXID, locations, host found at the same location)
    for c in result["components"]:
        for file, found_at in _copies(c):
            ident = f"SPDXRef-Package-{len(placed) + 1}"
            entry = {"SPDXID": ident, "name": c["name"], "versionInfo": c["version"], "downloadLocation": "NOASSERTION",
                     "filesAnalyzed": False, "primaryPackagePurpose": "LIBRARY",
                     "licenseConcluded": "NOASSERTION",
                     "licenseDeclared": _spdx_license(c.get("license"), extracted),
                     "copyrightText": "NOASSERTION",
                     "comment": "identified by " + "; ".join(e["method"] for e in c["evidence"])
                                + (f"; vulnerabilities {_why_unchecked(c)}" if c.get("vulnerabilities_checked") is False else ""),
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                       "referenceLocator": c["purl"]}]
                     + [{"referenceCategory": "SECURITY", "referenceType": "advisory",
                         "referenceLocator": f"https://osv.dev/vulnerability/{v['osv_ids'][0]}",
                         "comment": f"{v['id']}, {v['severity'].lower()}"} for v in advisories.get(c["purl"], [])]}
            if file:
                entry["checksums"] = _spdx_checksums(file)
                by_file[file["sha1"]] = ident
                for location in file["locations"]:
                    at.setdefault(location, ident)
            else:
                merged[c["purl"]] = ident
            packages.append(entry)
            placed.append((ident, file["locations"] if file else found_at, not file))
    for kind, entries in (("first-party", result["first_party"]), ("unidentified", result["unidentified"])):
        for jar in entries:
            ident = f"SPDXRef-Package-{len(placed) + 1}"
            entry = {"SPDXID": ident, "name": jar["filename"], "downloadLocation": "NOASSERTION",
                     "filesAnalyzed": False, "primaryPackagePurpose": "FILE", "checksums": _spdx_checksums(jar),
                     "licenseConcluded": "NOASSERTION", "licenseDeclared": _spdx_license(jar.get("license"), extracted),
                     "copyrightText": "NOASSERTION",
                     "comment": kind + (f": {jar['reason']}" if jar.get("reason") else "")
                     + (f"; declares {jar['coordinate']}" if jar.get("coordinate") else "")}
            packages.append(entry)
            by_file.setdefault(jar["sha1"], ident)
            for location in jar["locations"]:
                at.setdefault(location, ident)
            placed.append((ident, jar["locations"], False))
    for ident, locations, shaded in placed:
        holders = []
        for location in locations:
            # A library shaded into a jar is reported at the jar's own location.
            holder = at.get(location) if shaded else None
            if not holder or holder == ident:
                holder = next((at[p] for p in reversed(list(dependencies.containers(location))) if p in at), None)
            if not holder:
                number = dependencies.input_of(location, names)
                holder = input_ids[number] if number is not None else None
            if holder and holder != ident and holder not in holders:
                holders.append(holder)
        relationships += [_relationship(holder, "CONTAINS", ident) for holder in holders]
    by_file |= {node["id"]: merged[node["component"]["purl"]] for node in dependencies.nodes(result) if node["merged_into"]}
    needs: dict[str, set[str]] = {}
    for ident, targets in dependencies.edges(result).items():
        needs.setdefault(by_file[ident], set()).update({by_file[t] for t in targets if t in by_file} - {by_file[ident]})
    relationships += [_relationship(element, "DEPENDS_ON", related) for element, needed in needs.items() for related in sorted(needed)]
    stamp = datetime.fromisoformat(result["finished"]).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": ", ".join(names) or "binwitness scan",
        "documentNamespace": f"https://spdx.org/spdxdocs/binwitness-{uuid.uuid4()}",
        "creationInfo": {"created": stamp, "creators": [f"Tool: binwitness-{__version__}"]},
        **({"comment": "Not complete: " + "; ".join(missing)} if (missing := gaps(result)) else {}),
        "packages": packages,
        "relationships": relationships,
    }
    if extracted:
        document["hasExtractedLicensingInfos"] = list(extracted.values())
    return document


def _relationship(element: str, kind: str, related: str) -> dict:
    return {"spdxElementId": element, "relationshipType": kind, "relatedSpdxElement": related}


def _spdx_checksums(file: dict) -> list[dict]:
    return [{"algorithm": "SHA1", "checksumValue": file["sha1"]}] + (
        [{"algorithm": "SHA256", "checksumValue": file["sha256"]}] if file.get("sha256") else [])


def _spdx_license(license_: dict | None, extracted: dict) -> str:
    """An SPDX expression for a declaration: the expression the registry gives, or the names joined as
    alternatives (how binwitness reads licenses listed side by side). A name without an SPDX id, or an
    expression SPDX tools would refuse, becomes a ``LicenseRef-`` that carries the text as found."""
    license_ = license_ or {}
    source = license_.get("source") or "the component"
    expressions = list(dict.fromkeys(license_.get("expressions") or []))
    if expressions:
        parts = []
        for expression in expressions:
            if not is_spdx_expression(expression, any_id=source == "deps.dev"):
                parts.append(_license_ref(expression, source, extracted))
                continue
            for old, new in _SPDX_23.items():
                expression = re.sub(rf"(?<![\w.+-]){re.escape(old)}(?![\w.+-])", new, expression)
            parts.append(f"({expression})" if len(expressions) > 1 and re.search(r" (AND|OR) ", expression)
                         else expression)
        return " OR ".join(parts)
    names = list(dict.fromkeys(license_.get("names") or []))
    if not names:
        return "NOASSERTION"
    parts = [_SPDX_23.get(spdx_id(name), spdx_id(name)) or _license_ref(name, source, extracted) for name in names]
    return parts[0] if len(parts) == 1 else " OR ".join(parts)


# Ids the SPDX license list keeps only as deprecated, that SPDX 2.3 tools read as an exception: the expression
# that replaced them, still without "only" or "or later".
_SPDX_23 = {"GPL-2.0-with-classpath-exception": "GPL-2.0 WITH Classpath-exception-2.0"}


def _license_ref(text: str, source: str, extracted: dict) -> str:
    for ident, entry in extracted.items():
        if entry["extractedText"] == text:
            return ident
    ident = "LicenseRef-" + (re.sub(r"[^A-Za-z0-9.]+", "-", text).strip("-.")[:60] or "unnamed")
    while ident in extracted:
        ident += "-1"
    extracted[ident] = {"licenseId": ident, "extractedText": text, "name": text,
                        "comment": f"named so by {source}; binwitness has the name, not the license text"}
    return ident


def _hashes(file: dict) -> list[dict]:
    return [{"alg": "SHA-1", "content": file["sha1"]}] + (
        [{"alg": "SHA-256", "content": file["sha256"]}] if file.get("sha256") else [])


def _license_entries(names: list[str]) -> list[dict]:
    """SPDX ids where the name has one: policy tools match licenses by id, not by name."""
    entries = []
    for name in names:
        entry = {"id": spdx_id(name)} if spdx_id(name) else {"name": name}
        if {"license": entry} not in entries:
            entries.append({"license": entry})
    return entries


def _subject(described: dict) -> dict:
    entry = {"type": "application", "bom-ref": f"input:{described['name']}", "name": described["name"]}
    if described.get("sha256"):
        entry["hashes"] = [{"alg": "SHA-256", "content": described["sha256"]}]
    return entry


def _counts(component: dict, table: dict) -> list[int]:
    levels = [table[k]["severity"] for k in component["vulnerabilities"]]
    return [levels.count(s) for s in SEVERITIES]


def components_csv(result: dict, path: Path):
    table = result["vulnerabilities"]
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        # The byte order mark tells Excel the encoding; without it, non-ASCII paths come out garbled.
        writer = _Sheet(handle)
        writer.writerow(["ecosystem", "name", "version", "purl", "scope", "confidence", "identified by",
                         "published artifact", "also published as", "contained in", "license family", "licenses",
                         *[s.lower() for s in SEVERITIES], "vulnerabilities", "occurrences", "first location",
                         "upgrade", "upgrade family", "brought in by", "vulnerabilities as a product", "why no license"])
        families = families_of(result)
        not_checked = products.not_checked(result)
        as_a_product = {row["purl"]: row["text"] for row in not_checked if row["purl"]}
        for c in result["components"]:
            license_ = c.get("license") or {}
            writer.writerow([
                c["ecosystem"], c["name"], c["version"], c["purl"], c["scope"], c["confidence"],
                "; ".join(e["method"] for e in c["evidence"]),
                "; ".join(sorted({f["published"] + (f" ({f['repository']})" if f.get("repository") else " (not asked)" if f.get("not_asked") else "")
                                  for f in c["files"]})),
                "; ".join(dict.fromkeys(p for f in c["files"] for p in f.get("also_published_as", []))),
                "; ".join(c["contained_in"]),
                license_.get("family", ""), licenses_of(c),
                # A blank, not a 0, where nothing was found because not everything was looked up.
                *(n or "" if _unchecked(c, result) else n for n in _counts(c, table)),
                " ".join(c["vulnerabilities"] + ([f"({vulns.NOT_ASKED})"] if vulns.is_not_asked(c) else ["(lookup incomplete)"] if vulns.is_not_checked(c)
                                                 else [])),
                len(c["locations"]), c["locations"][0], advice_text(c, families.get(c.get("upgrade_family"))),
                family_text(families[c["upgrade_family"]]) if c.get("upgrade_family") in families else "",
                "; ".join(brought_in_by(c)), as_a_product.get(c["purl"], ""), "" if licenses_of(c) else why_no_license(c, result)])
        # What was delivered is no component when it is first-party, or when nothing says what it is.
        for row in not_checked:
            if not row["purl"]:
                writer.writerow(["APPLICATION", row["application"] or "(not among the components)", *[""] * 3, row["known_as"] or "", *[""] * 13,
                                 row["location"] or "", *[""] * 3, row["text"], ""])


def licenses_of(component: dict) -> str:
    license_ = component.get("license") or {}
    return beside(license_.get("expressions") or license_.get("names") or [])


def why_no_license(component: dict, result: dict) -> str:
    looked_up = (component.get("license") or {}).get("looked_up")
    if "not_asked" in (component.get("license") or {}):
        return said("not asked: no public list has the name or the version")
    if not result["options"].get("licenses", True) or looked_up is False:
        return said("not looked up")
    # The results of versions before 1.18.0 do not tell the two apart.
    return said("looked up, none found") if looked_up else said("not known")


def brought_in_by(component: dict) -> list[str]:
    """The ways to a component from what the project itself requires."""
    found = brought_in(component)
    ways = [" > ".join(path) for path in found["paths"] if len(path) > 1][:3]
    more = found["total"] - len(ways) - sum(1 for path in found["paths"] if len(path) == 1)
    return ([said("the project itself")] if found["direct"] else []) + ways + ([said("{n} more", n=more)] if more > 0 else [])


def _brought_in_text(component: dict) -> str:
    """For a line about one finding: the dependency of the project's own to look at, when it is not the package."""
    found = brought_in(component)
    if found["direct"] or not found["paths"]:
        return ""
    others = len({path[0] for path in found["paths"]}) - 1
    # Past the paths kept, how many different dependencies the rest begin with is not known.
    more = f" and {'at least ' if found['total'] > len(found['paths']) else ''}{others} more" if others else ""
    return f", brought in by {found['paths'][0][0]}{more}"


def vulnerabilities_csv(result: dict, path: Path, accepted: dict[tuple[str, str, str], str] | None = None):
    """``accepted``: by id, ecosystem and package, what a gate was told of a finding's acceptance."""
    accepted_of: dict[str, list[str]] = {}
    for (ident, _, _), text in (accepted or {}).items():
        accepted_of.setdefault(ident, []).append(text)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(["id", "aliases", "severity", "severity source", "cvss score", "cvss vector",
                         "known exploited (CISA KEV)", "malicious package", "published", "affects", "summary",
                         "reachability (whether application code can call the affected classes; not a verdict on "
                         "exploitability)", "only in development dependencies", "only in components known by a trace", "accepted"])
        scopes, by_a_trace = scopes_of(result), known_by_a_trace(result)
        of_products = _of_products(result)
        for v in result["vulnerabilities"].values():
            also = [text for ident in {v["id"], *v["aliases"]} for text, _ in of_products.pop(ident, ())]
            affects = "; ".join(f"{ref} (fixed: {', '.join(x['fixed']) or 'none listed'}"
                                + (f"; advisory names {x['via']})" if x.get("via") else ")")
                                for ref, x in v["affects"].items())
            affects = "; ".join([affects, *sorted(also)])
            reached = [(ref, x["reachability"]) for ref, x in v["affects"].items() if x.get("reachability")]
            reach = reachability.brief(reached[0][1]) if len(reached) == 1 else " | ".join(
                f"{ref}: {reachability.brief(found)}" for ref, found in reached)
            writer.writerow([v["id"], " ".join(v["aliases"]), v["severity"], v["severity_source"], v["cvss_score"],
                             v["cvss_vector"], v["kev_date_added"] or "", "yes" if v["malicious"] else "",
                             v["published"], affects, v["summary"], reach, "yes" if dev_only(v, scopes) else "",
                             "yes" if trace_only(v, by_a_trace) else "", "; ".join(accepted_of.get(v["id"], ()))])
        for ident, stated in of_products.items():
            entry = stated[0][1]
            writer.writerow([ident, "", entry["severity"], entry["cvss_source"], entry["cvss_score"], entry["cvss_vector"],
                             entry["kev_date_added"] or "", "", entry["published"], "; ".join(text for text, _ in stated),
                             entry["description"], "", "", "", ""])
        # Without it, a table without rows reads the same whether nothing was found or nothing was looked up.
        if missing := _not_in_a_table(result):
            writer.writerow(["INCOMPLETE", *[""] * 9, missing, "", "", "", ""])


UPGRADE_COLUMNS = ["step", "action", "what to change", "what of it", "version in use", "target version", "new coordinates", "release lines crossed",
                   "worst severity", "known exploited (CISA KEV)", "findings with a potential path", "clears", "remain", "brings in",
                   "findings cleared", "findings that remain", "why they remain", "findings brought in", "without leaving the release line",
                   "with the whole family", "fixed under other coordinates", "merged into", "brought in by", "identified as", "verdict", "notes",
                   "why not a lower fixed version", "only if"]


def upgrades_csv(result: dict, path: Path):
    """A row for each step of the plan, in its order, then one for each component or family that no advice could be worked out for."""
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(UPGRADE_COLUMNS)
        steps, not_checked = plan(result)
        for number, step in enumerate(steps, 1):
            writer.writerow(_upgrade_row(step, number))
        for entry in not_checked:
            writer.writerow(_upgrade_row({"action": "not checked", "target": None, "remaining": entry["findings"], "clears": [], "introduced": [],
                                          "why_remaining": [{"reason": entry["reason"], "ids": entry["findings"]}], **entry}, ""))
        turned_off = not result["options"].get("upgrades") and result["options"].get("vulnerabilities", True)
        if missing := _not_in_a_table(result, ["upgrade targets not looked for"] if turned_off else []):
            writer.writerow(["", "INCOMPLETE", *[""] * 23, missing, "", ""])


def _not_in_a_table(result: dict, more: Sequence[str] = ()) -> str:
    found = coverage.gaps(result)
    return coverage.in_sections([*found, *coverage.others(result)], more) if found or more else ""


def outcome_text(found: dict | None) -> str:
    """5.3.39 (clears 10, 2 remain: CVE-…, CVE-…)"""
    if not found:
        return ""
    return f"{target_text(found)} (clears {len(found['clears'])}" + "".join(
        f", {len(found[key])} {verb}: {' '.join(found[key])}" for key, verb in (("remaining", "remain"), ("introduced", "brought in")) if found[key]) + ")"


def what_of_it(step: dict, shown: Callable[[str], str] = str) -> list[str]:
    """The artifacts of a family, with what each keeps and what it would need alone, or what is inside a host, with where to it goes.
    ``shown``: how the purl of one is written."""
    if step.get("bundled"):
        return [step_text({**one, "action": "upgrade" if one["target"] else "replace or remove"}) for one in step["bundled"]]
    alone = {one["component"]: one for one in step.get("per_member") or ()}
    parts = []
    for purl in step.get("members") or ():
        one = alone.get(purl, {})
        told = [said("{n} remain: {ids}", n=len(one["remaining"]), ids=beside(one["remaining"], " "))] if one.get("remaining") else []
        told += [said("{n} brought in: {ids}", n=len(one["introduced"]), ids=beside(one["introduced"], " "))] if one.get("introduced") else []
        told += [said("alone it would need {version}", version=one["own_target"])] if one.get("own_target") else []
        parts.append(said("{what} ({told})", what=shown(purl), told=beside(told)) if told else shown(purl))
    return parts + [said("{name} (left behind: last release {version})", name=shown(one["component"]), version=one["last_version"])
                    for one in step.get("left_behind") or ()]


def step_notes(step: dict) -> list[str]:
    """What to know before a step is taken."""
    if step["action"] == HOST:
        return [step["meaning"]] + ([said("advice for the host itself: {advice}", advice=step["host_upgrade"])] if step["host_upgrade"] else [])
    notes = [*step.get("caveats", ()), *(
        said("{id} comes from the advisory of {name} (fixed: {versions})", id=x["id"], name=x["via"], versions=beside(x["fixed"], ", ")) if x["fixed"]
        else said("{id} comes from the advisory of {name} (fixed: none listed)", id=x["id"], name=x["via"]) for x in step.get("via_alias") or ())]
    if not step["target"] and (versions := named_as_fixed(step)):
        notes.append(said("the advisories name as fixed: {versions}", versions=versions))
    return notes


def named_as_fixed(entry: dict) -> str:
    """CVE-2023-26464: 2.0; GHSA-x: 1.2, 2.1. A vulnerability with no version there is not one that is fixed."""
    return beside(said("{what}: {outcome}", what=ident, outcome=beside(versions, ", ")) for ident, versions in (entry.get("osv_fixed") or {}).items()
                  if versions)


def fixed_elsewhere(step: dict) -> str:
    found: dict[str, dict] = {}
    for one in [step, *step.get("per_member", ())]:
        for other in one.get("fixed_elsewhere", ()):
            found.setdefault(other["package"], {}).update(other["fixed"])
    return upgrades.elsewhere_text([{"package": package, "fixed": fixed} for package, fixed in found.items()])


def step_ways(step: dict) -> list[str]:
    """From which dependencies of the project's own the ways lead to what a step changes."""
    ways = step.get("brought_in_by") or {}
    more = ways.get("total", 0) - len(ways.get("paths", ())) - (1 if ways.get("direct") else 0)
    return ([said("the project itself")] if ways.get("direct") else []) + list(ways.get("paths", ())) + ([said("{n} more", n=more)] if more > 0 else [])


def _upgrade_row(step: dict, number: int | str) -> list:
    paths = step["with_potential_path"]
    return [number, step["action"], step.get("family") or step.get("product") or step.get("host") or step["component"], "; ".join(what_of_it(step)),
            step.get("version", ""), target_text(step) if step.get("target") or step.get("later_than") else "", step.get("target_package", ""), crossing_text(step.get("crosses")),
            (step["worst_severity"] or "").lower(), "yes" if step["known_exploited"] else "", "" if paths is None else paths,
            *(len(step[key]) for key in ("clears", "remaining", "introduced")), " ".join(step["clears"]), " ".join(step["remaining"]),
            "; ".join(f"{' '.join(why['ids'])}: {why['reason']}" if why["ids"] else str(why["reason"]) for why in step.get("why_remaining") or ()),
            " ".join(step["introduced"]), outcome_text(step.get("same_line")), outcome_text(step.get("with_all_members")),
            fixed_elsewhere(step),
            "; ".join(dict.fromkeys(host for one in step.get("merged_into") or () for host in one["in"])),
            "; ".join(step_ways(step)), step.get("confidence", ""), step.get("verdict", ""), "; ".join(step_notes(step)),
            " | ".join(lower_of(step)), only_if(step)]


def lower_of(step: dict) -> list[str]:
    """Why a step, or each of those inside a host, goes to a later version than one that an advisory names as fixed."""
    if bundled := step.get("bundled"):
        return [text for one in bundled for text in upgrades.lower_texts(one.get("lower_fixed_versions") or (), uncovered.first_few, name_of(one["component"]))]
    return upgrades.lower_texts(step.get("lower_fixed_versions") or (), uncovered.first_few)


def _of_products(result: dict) -> dict[str, list[tuple[str, dict]]]:
    """By CVE id, what is to be said of it for each product that the user named, worst first."""
    found = sorted(((entry, one) for one in result.get("products") or () for entry in one["vulnerabilities"]),
                   key=lambda pair: (SEVERITIES.index(pair[0]["severity"]), pair[0]["id"]))
    by_id: dict[str, list[tuple[str, dict]]] = {}
    for entry, one in found:
        by_id.setdefault(entry["id"], []).append((products.of_a_vulnerability(one, entry), entry))
    return by_id


CANDIDATE_COLUMNS = ["id", "severity", "cvss score", "cvss vector", "cvss source", "nvd status", "disputed",
                     "known exploited (CISA KEV)", "published", "component", "cpe", "affected versions",
                     "versions from", "only on a line below those listed", "product in the CNA's record", "cna",
                     "cna published", "only together with another product", "learned link (package / product / project)",
                     "link learned from", "link rests on one CVE", "packages linked with this cpe", "reached by",
                     "modules the vendor's advisory names", "advisory names another module",
                     "same flaw as finding", "names only another language", "named classes in this jar",
                     "named classes not in this jar", "classes the fix changed", "of them in this jar",
                     "none of the fix's classes in this jar", "module not determined by the record", "fix commits",
                     "cwe", "description", "url", "data as of", "corroborated", "other module's own classes not read",
                     "versions in OSV's advisory for the package", "versions in the CNA's record"]
REACHED_BY = {"learned": "learned link", "relocated": "link learned for relocated coordinates",
              "named": "named in the record", "advisory": "named in the vendor's advisory",
              "cna_package": "package named in the CNA's record", "cna_cpe": "CPE in the CNA's record",
              "cna_learned": "learned link (product in the CNA's record)",
              "advisory_direct": "module named in the vendor's advisory, with its versions",
              "sibling": "a CVE OSV attributes to another module of the project",
              "ranges_differ": "learned link; NVD's versions hold this one, and those of OSV's advisory for the package do not"}
UNPLACED_SHOWN = 3
VERSIONS_FROM = {"nvd": "NVD", "cna": "CNA's record", "advisory": "vendor's advisory",
                 "osv": "OSV's advisory for the other module"}
SIBLING_EVIDENCE = {"fixed_classes": "holds classes the fix changed", "named_classes": "holds classes the record names",
                    "listing": "holds at least half of its classes", "modules_named": "the record names this module",
                    "another_build": "another build of this very module",
                    "fixed_classes_only": "holds classes the fix changed; that module's own were not read, to compare them",
                    "fixed_classes_not_in_sibling": "holds classes the fix changed, while that module's own jar holds none of them",
                    # Until 1.18.
                    "main_module": "the record does not say which module; this is the project's main one"}


def _reached_text(pair: dict) -> str:
    if pair.get("basis") == "relocated":
        return f"link learned for {pair['learned_for']}, relocated by {pair['relocated_by']}"
    if pair.get("basis") == "sibling":
        said, how = f"OSV attributes the CVE to {', '.join(pair['attributed_to'])}, ", pair["sibling_evidence"]
        if pair["cpe"]:
            said = "learned link; " + said
        if how in ("fixed_classes", "named_classes", "listing"):
            said += "whose code this jar bundles: it " if pair["sibling"] == "aggregate" else "which publishes no jar at this version: "
        elif how == "main_module":
            said += "which publishes no jar at this version: "
        elif how in ("fixed_classes_only", "fixed_classes_not_in_sibling"):
            said += "and this jar "
        elif how == "modules_named":
            said += "and "
        return said + SIBLING_EVIDENCE.get(how, how)
    return REACHED_BY.get(pair.get("basis", "learned"), "")


def candidates_csv(result: dict, path: Path):
    """One row per candidate and component. Written also when candidates were not looked for, with that
    said in it: an empty table would read as "none found"."""
    summary = (result.get("summary") or {}).get("candidates") or {}
    links = result.get("candidate_links") or {}
    dates = "; ".join(f"{name} {stamp[:10]}" for name, stamp in (summary.get("data_as_of") or {}).items() if stamp)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(CANDIDATE_COLUMNS)
        if not summary.get("checked"):
            row = {"id": "not checked", "description": summary.get("not_checked") or "candidates were not looked for",
                   "data as of": dates}
            writer.writerow([row.get(column, "") for column in CANDIDATE_COLUMNS])
            return
        rows = []
        for c in (result.get("candidates") or {}).values():
            for ref, a in c["affects"].items():
                link = (links.get(ref) or {}).get(a["cpe"]) or {}
                rows.append([c["id"], c["severity"], c["cvss_score"], c["cvss_vector"], c["cvss_source"], c["status"],
                             "yes" if c["disputed"] else "", c["kev_date_added"] or "", (c["published"] or "")[:10],
                             ref, a["cpe"], a["versions"], VERSIONS_FROM.get(a.get("versions_from", "nvd"), ""),
                             "yes" if a.get("below_listed_lines") else "", a.get("cna_product") or "",
                             c.get("cna") or "", (c.get("cna_published") or "")[:10],
                             "yes" if a["conditional"] else "", _link_text(link),
                             " ".join(link.get("learned_from") or []), "yes" if a["single_cve_link"] else "",
                             link.get("packages", ""), _reached_text(a),
                             " ".join(c.get("advisory_modules") or []),
                             "yes" if a.get("advisory_names_another_module") else "",
                             " ".join(a.get("related_findings") or []), "yes" if a.get("other_language_only") else "",
                             _classes_text(a.get("classes_in_jar"), c), _classes_text(a.get("classes_not_in_jar"), c),
                             " ".join(c.get("fixed_classes") or []), _fixed_text(a.get("fixed_classes_in_jar", []), c),
                             "yes" if a.get("fixed_classes_not_in_jar") else "",
                             "yes" if a.get("sibling_evidence") == "main_module" else "",
                             " ".join(f["url"] for f in c.get("fix_commits") or []),
                             " ".join(c["cwe"]), c["description"], c["url"], dates,
                             (a.get("corroborated_by") or "").replace("_", " "),
                             "yes" if a.get("sibling_evidence") == "fixed_classes_only" else "", a.get("osv_versions", ""),
                             a.get("cna_versions", "")])
        rows.sort(key=lambda r: (SEVERITIES.index(r[1]), r[0], r[9]))
        writer.writerows(rows)


def _link_text(link: dict) -> str:
    if not link:
        return ""
    text = (f"{link['shared']}/{link['package_cves']} / {link['product_same_project']}/{link['product_attributed']}"
            f" / {link['project_shared']}/{link['project_cves']}")
    if "ranges_meet" in link:
        text += f"; versions meet on {link['ranges_meet']} of {link['ranges_meet'] + link['ranges_apart']}"
    return text


def _classes_text(names: list[str] | None, candidate: dict) -> str:
    if names is None:
        return "jar contents unknown" if candidate.get("classes_named") else ""
    return " ".join(names)


def _fixed_text(names: list[str] | None, candidate: dict) -> str:
    if names is None:
        return "jar contents unknown" if candidate.get("fixed_classes") else ""
    return " ".join(names)


def render_summary(result: dict) -> str:
    s, options = result["summary"], result["options"]
    c, j, v = s["components"], s["jars"], s["vulnerabilities"]
    incomplete = s.get("incomplete") or {}
    lines = [f"components   {c['total']}" + (
        f"  ({_listing(sorted(c['by_ecosystem'].items()))}; "
        f"{_listing((k, c['by_confidence'].get(k, 0)) for k in CONFIDENCE)})"
        if c["total"] else "") + coverage.not_opened(result)]
    if by_a_trace := c["by_confidence"].get("trace"):
        lines.append(f"             {by_a_trace} known only by a version number left in what {'it was' if by_a_trace == 1 else 'they were'} "
                     "merged or packed into (trace)")
    lines.append(f"jars         {j['distinct_files']} distinct" + (
        ": " + _listing([("third-party", j["third_party"]), ("first-party", j["first_party"]),
                         ("inside identified libraries", j.get("inside_identified_libraries", 0)),
                         ("unidentified", j["unidentified"])]) if j["distinct_files"] else "")
        + (f"; {j['skipped_java_runtime']} Java runtime jars skipped" if j.get("skipped_java_runtime") else "")
        + (f"; not looked up: {n} of the unidentified" if (n := incomplete.get("jars_not_looked_up")) else ""))
    scripts = s.get("scripts") or {}
    # Not in results of versions before 1.15.0, which did not look these up.
    in_jars = s.get("scripts_in_published_jars") or {}
    if any(scripts.values()) or any(in_jars.values()):
        lines.append("scripts      " + _listing([("matched", scripts["matched"]),
                                                  ("version not determined", scripts["version_not_determined"]),
                                                  ("bundles", scripts["bundles"] and f"{scripts['bundles']} (not known in full what is packed into them)"),
                                                  ("unmatched", scripts["unmatched"]),
                                                  ("project files not looked up",
                                                   scripts["project_files_not_looked_up"]),
                                                  ("in published jars", any(in_jars.values()) and f"{sum(in_jars.values())} (" + _listing(
                                                      (kind.replace("_", " "), n) for kind, n in in_jars.items()) + ")")])
                     + _scripts_not_asked(result))
        lines += [f"             {told}" for told in uncovered.told_by_scripts(result)]
    if j["differ_from_published"] or j["not_on_central"] or j["repackaged"]:
        lines.append(f"             {j['differ_from_published']} differ from the published artifact, "
                     f"{j['repackaged']} repackaged with unchanged contents"
                     + (f" ({j['copies_of_identified_jars']} by the entries of another jar in the delivery)"
                        if j.get("copies_of_identified_jars") else "")
                     + f", {j['not_on_central'] - (not_asked := s.get('names_not_asked', {}).get('jars_not_asked', 0))} declare coordinates not published on Maven Central"
                     + (" or the --maven-repo repositories" if options.get("maven_repos") else "")
                     + (f", {not_asked} coordinates that are on no public list, so nobody was asked whether they are published" if not_asked else "")
                     + (f"; not compared: {n}" if (n := incomplete.get("jar_files_not_compared")) else ""))
    if not options.get("vulnerabilities", True):
        lines.append("vulns        not looked up (--no-vulns)")
    else:
        lines.append(f"vulns        {v['total']} distinct" + (": " + _listing(
            [(k.lower(), n) for k, n in v["by_severity"].items()]
            + [("known exploited", v["known_exploited"]), ("MALICIOUS", v["malicious_packages"])])
            if v["total"] else "") + ("; known exploited: not known" if coverage.without_exploit_data(result) else "") + coverage.not_checked(result))
        scopes = scopes_of(result)
        dev = Counter(x["severity"] for x in result["vulnerabilities"].values() if dev_only(x, scopes))
        if dev:
            lines.append(f"             {dev.total()} of them only in development dependencies: "
                         + _listing((k.lower(), dev[k]) for k in SEVERITIES))
        by_a_trace = known_by_a_trace(result)
        weak = Counter(x["severity"] for x in result["vulnerabilities"].values() if trace_only(x, by_a_trace))
        if weak:
            lines.append(f"             {weak.total()} of them only in components known by a trace: "
                         + _listing((k.lower(), weak[k]) for k in SEVERITIES))
        lines += _worst(result)
        lines += _reach_lines(result)
        advice = (s.get("upgrades") or {})
        if options.get("upgrades") and advice.get("by_verdict"):
            absent = [(upgrades.by_the_index(block), len(block.get("fix_versions_not_published") or ()))
                      for c in result["components"] if (block := c.get("upgrade"))]
            together = advice.get("families")
            lines.append("upgrades     " + _listing((_VERDICT_LABEL[k], n) for k, n in advice["by_verdict"].items())
                         + "".join(f"; {n} advisor{'y names' if n == 1 else 'ies name'} a fixed version that is not {where}"
                                   for of_the_index, where in ((False, "published"), (True, "in the local hash index, which does not tell whether it was published"))
                                   if (n := sum(number for indexed, number in absent if indexed is of_the_index)))
                         + (f"; {together} release famil{'y' if together == 1 else 'ies'} (artifacts of one group "
                            "and version) with one target each" if together else "") + coverage.without_a_target(result))
        lines += _step_lines(result)
        lines += _candidate_lines(s.get("candidates"))
        lines += _unplaced_lines(result)
        lines += _product_lines(result)
    if not options.get("licenses", True):
        lines.append("licenses     not looked up (--no-licenses)")
    elif c["total"]:
        lines.append("licenses     " + _listing(sorted(s["licenses"]["by_family"].items()))
                     + coverage.without_a_license(result))
    if failed := coverage.incomplete(result):
        fields = list(dict.fromkeys(gap.field for gap in failed if gap.field != "warnings"))
        lines.append("INCOMPLETE   " + "; ".join(gap.text for gap in failed)
                     + f" (see warnings{', and in binwitness.json ' + ', '.join(fields) if fields else ''})")
        lines += [f"             {_with_one(what, names)}" for _, what, names in registries.told_apart(result, registries.NOT_CHECKED)]
        lines += [f"             {command}"] if (command := coverage.to_install(result)) else []
    lines += [f"not asked    {_with_one(gap.what, [gap.example])}{f' and {gap.count - 1} more' if gap.count > 1 else ''}"
              f"{f'; {gap.follows}' if gap.follows else ''} (names_not_asked in binwitness.json)" for gap in coverage.not_asked(result)]
    lines += [f"own          {_with_one(what, names)} (kept_back in binwitness.json)" for _, what, names in registries.told_apart(result, registries.OWN)]
    files, folders = uncovered.projects_and_packages(result.get("not_covered") or {})
    if files:
        lines.append("NOT COVERED  " + "; ".join(f"{ecosystem}: {uncovered.one_of(found_at)}" for ecosystem, found_at in files.items())
                     + " (what they ask for is not in this result; see warnings, and not_covered in binwitness.json)")
    if folders:
        lines.append(f"NOT COVERED  {uncovered.without_metadata(folders, uncovered.one_of)} (their versions are not known; see warnings, and not_covered in "
                     "binwitness.json)")
    if missing := uncovered.missing_dependencies(result, uncovered.one_of):
        number = sum(len({name for asked in asks.values() for name in asked}) for asks in result["missing_dependencies"].values())
        lines.append(f"MISSING      {'; '.join(missing)} ({uncovered.not_in_it(number)}; see warnings, and missing_dependencies in binwitness.json)")
    for ecosystem, source in source_only.of(result).items():
        lines.append(f"NOT KNOWN    {source_only.what(ecosystem, source)}: they import {uncovered.one_of(source_only.names(source))} "
                     "(see warnings, and source_only in binwitness.json)")
    if nameless := uncovered.nameless(result):
        lines.append("NO VERSION   " + "; ".join(f"{what}, not looked up: {uncovered.one_of(names)}" for _, what, names in nameless.values())
                     + f" (see {', '.join(nameless)} in binwitness.json)")
    if packed := uncovered.packed_alone(result):
        lines.append(f"NOT KNOWN    {uncovered.counted(len(packed), 'packed script')} whose contents are not known: {uncovered.one_of(packed)} "
                     "(see packed_scripts in binwitness.json)")
    lines += [f"OUT OF SCOPE {_with_one(gap.what, [gap.example])} (Trivy and Syft read them)" for gap in coverage.others(result) if gap.name == "images"]
    unknown_offline = sum(1 for u in result["unidentified"] if u["reason"] == OFFLINE_UNKNOWN)
    if unknown_offline and options.get("lookup") != "online" \
            and "maven-hashes" not in (result.get("data_sources") or {}).get("local", {}):
        lines.append(f"tip          {unknown_offline} jar{'' if unknown_offline == 1 else 's'} not identified offline: "
                     + HASH_INDEX_MISSING)
    lines += [f"tip          {warning}" for warning in result["warnings"]
              if warning.endswith("run `binwitness db sync fixes`")]
    unnamed = [u for u in result["unidentified"] if u["reason"].startswith("no registry has this file")]
    if unnamed and not (options.get("class_search") and options.get("maven_repos")):
        lines.append(f"tip          {len(unnamed)} unidentified jar{'' if len(unnamed) == 1 else 's'}: "
                     + " ".join(x for x in (
                         "--class-search compares rebuilt jars with Maven Central by content;"
                         if not options.get("class_search") else "",
                         "--maven-repo URL also checks another repository (milestones, a vendor's own)"
                         if not options.get("maven_repos") else "") if x).rstrip(";"))
    lines += _names_not_published(result)
    if result["warnings"]:
        lines.append(f"warnings     {len(result['warnings'])} (see binwitness.json)")
    lines += _sent(s.get("requests"))
    return lines_shown(lines)


def _scripts_not_asked(result: dict) -> str:
    """The rest of the line counts places, of which one script can have several."""
    places = len(result.get("scripts_not_looked_up") or ())
    scripts = ((result.get("summary") or {}).get("incomplete") or {}).get("scripts_not_looked_up", 0)
    return f"; not looked up: {places or scripts} of the unmatched" + (f" ({scripts} different)" if places > scripts > 0 else "") if places or scripts else ""


def _with_one(what: str, names: Sequence[str]) -> str:
    return f"{what}: {uncovered.one_of(names)}"


OPTIONS_SHOWN = 10


def _names_not_published(result: dict) -> list[str]:
    entries = result.get("names_not_published") or []
    if not entries:
        return []
    count, more = sum(len(entry["names"]) for entry in entries), len(entries) - OPTIONS_SHOWN
    return [f"tip          {count} name{'' if count == 1 else 's'} asked about that no registry has. If they are your own, these options keep "
            "them here the next time:", *(f"             {entry['option']} {entry['prefix']}  ({uncovered.first_few(entry['names'])})" for entry in entries[:OPTIONS_SHOWN]),
            *([f"             and {more} more (names_not_published in binwitness.json)"] if more > 0 else [])]


def _sent(requests: dict | None) -> list[str]:
    if requests is None:    # a result from before 1.17.0
        return []
    names, services, questions = (f"{requests[key]} {word}{'' if requests[key] == 1 else 's'}" for key, word in (
        ("names", "name"), ("services", "service"), ("questions", "request")))
    questions += outgoing.unanswered(requests)
    cached = f"{requests['from_cache']} answer{'' if requests['from_cache'] == 1 else 's'} from the cache" + (
        f", {kept} not sent" if (kept := requests.get("not_sent")) else "")
    return [f"sent out     {names} to {services} in {questions}; {cached} ({outgoing.FILE_NAME} has each of them)"
            if requests["questions"] else f"sent out     nothing; {cached}" + (f" ({outgoing.FILE_NAME} has each of them)" if requests["from_cache"] or requests.get("not_sent") else "")]


STEPS_SHOWN = 20


def _step_lines(result: dict) -> list[str]:
    steps, _ = plan(result)
    if not steps:
        return []
    more = len(steps) - STEPS_SHOWN
    def lines(number, step):
        condition = only_if(step)
        yield f"             {number:>2}. {step_text(step)}" if not condition else f"                 {number:>2}. {condition}: {step_text(step)}"
        for label, text in other_ways(step, uncovered.first_few):
            yield f"                 or {label[0].lower()}{label[1:]}: {text}"

    return ["in order     " + f"{len(steps)} step{'' if len(steps) == 1 else 's'}" + (f", the first {STEPS_SHOWN} of them" if more > 0 else "")
            + " (upgrades.csv has them in full)" + coverage.without_a_target(result)] + [
        line for number, step in enumerate(steps[:STEPS_SHOWN], 1) for line in lines(number, step)] + (
        [f"             and {more} more" ] if more > 0 else [])


def _unplaced_lines(result: dict) -> list[str]:
    """The advisories about a delivered library's project that nothing places on one of its modules, the first few by name."""
    counts = ((result.get("summary") or {}).get("candidates") or {}).get("unplaced_advisories")
    if not counts or not counts["listed"] + counts["not_listed"]:
        return []
    named = [f"{' and '.join(p['name'] for p in row['packages'][:2])}: " + ", ".join(
        a["id"] + (" (known to be exploited)" if a["kev_date_added"] else "") for a in row["advisories"][:UNPLACED_SHOWN])
        + (f" and {more} more" if (more := len(row["advisories"]) - UNPLACED_SHOWN) > 0 else "")
        for row in result["unplaced_advisories"][:UNPLACED_SHOWN]]
    more = counts["rows"] - len(named)
    rest = f"{counts['not_listed']} other{'' if counts['not_listed'] == 1 else 's'} only counted, each with the reason (unplaced_advisories_not_listed there)"
    if not named:
        return [f"not placed   no advisory to look at; {counts['not_listed']} on other modules of what was delivered only counted, each with "
                "the reason (unplaced_advisories_not_listed in binwitness.json)"]
    return [f"not placed   {counts['listed']} advisor{'y' if counts['listed'] == 1 else 'ies'} on projects that the delivery holds modules of, where "
            f"nothing tells which module has the flaw; neither findings nor candidates: {'; '.join(named)}"
            + (f"; and {more} more project{'' if more == 1 else 's'}" if more > 0 else "") + " (unplaced_advisories in binwitness.json); " + rest]


def _candidate_lines(summary: dict | None) -> list[str]:
    if summary is None:  # a result from before 0.4.0
        return []
    if not summary.get("checked"):
        return [f"candidates   not checked: {summary.get('not_checked')}"]
    counts = summary["components"]
    dates = ", ".join(f"{name} of {stamp[:10]}" for name, stamp in summary.get("data_as_of", {}).items() if stamp)
    from_cna = summary.get("records_from_cna", 0)
    lines = [f"candidates   {summary['total']} CVE records not attributed to a package in the local OSV data"
             + (f" ({from_cna} of them as their CNAs published them: NVD has given no CPE yet)" if from_cna else "")
             + ", not counted above; leads for manual review" + (": " + _listing(
                 [(k.lower(), n) for k, n in summary["by_severity"].items()]
                 + [("disputed", summary["disputed"]), ("known exploited", summary["known_exploited"]),
                    ("only from links that rest on one CVE", summary["only_from_single_cve_links"])])
                 if summary["total"] else "") + " (candidates.csv)",
             f"             looked for in {counts['with_link']} components whose CPE could be learned; "
             f"{counts['without_link']} without one were not checked"
             + (f", nor {counts['not_checked']} more: " + "; ".join(summary.get("components_not_checked_because", {}))
                if counts["not_checked"] else "")
             + (f"; NVD has given no CPE yet to {sum(summary['nvd_records_without_cpe'].values()):,} records"
                if summary.get("nvd_records_without_cpe") else "")
             + (f" (local {dates})" if dates else "")]
    if because := summary.get("pairs_not_told_because"):
        number = sum(because.values())
        lines.append(f"             of {number} more pair{'' if number == 1 else 's'} of an advisory and a component nothing was told, since the "
                     "advisory is about another module of the project: " + "; ".join(f"{NOT_TOLD[why]} ({n})" for why, n in because.items()))
    if summary.get("pairs_corroborated"):
        lines.append(f"             {summary['corroborated']} of them corroborated on {summary['pairs_corroborated']} "
                     "component pairs: a record states the affected versions of the component's own line, and its "
                     "jar holds classes the fix changed or the vendor's advisory names the module")
    flagged, left_out = summary.get("pairs_flagged"), summary.get("pairs_left_out") or {}
    refused = sum((summary.get("links_refused") or {}).values())
    if flagged is not None:
        by_basis = summary.get("pairs_by_basis")
        lines.append(f"             {summary['pairs']} component pairs"
                     + (" (reached by " + _listing([(REACHED_BY[b], by_basis[b]) for b in REACHED_BY if b in by_basis])
                        + ")" if by_basis else "")
                     + ", flagged for review: " + _listing(
            [("same flaw as a finding", flagged["same_flaw_as_a_finding"]),
             ("record names only another language", flagged["other_language_only"]),
             ("named classes not in the jar", flagged["named_classes_not_in_jar"]),
             ("the vendor's advisory names another module", flagged.get("advisory_names_another_module", 0)),
             ("none of the classes its fix changed in the jar", flagged.get("fixed_classes_not_in_jar", 0)),
             ("only on a line below those the vendor lists", flagged.get("below_listed_lines", 0)),
             ("module not determined by the record", flagged.get("sibling_module_undetermined", 0)),
             ("the classes of the module that OSV names not read, to compare them", flagged.get("sibling_not_compared", 0))])
            # Results of 0.4.3 and 0.4.4 count only the pairs the advisory reached.
            + (f"; {summary['pairs_reached_by_advisory']} pairs reached through the vendor's advisory"
               if summary.get("pairs_reached_by_advisory") and not by_basis else "")
            + ("; pairs left out: " + _listing([(LEFT_OUT.get(k, k), n) for k, n in sorted(left_out.items())])
               if sum(left_out.values()) else "")
            + (f"; {refused} CPE links refused: NVD's versions never meet OSV's" if refused else "")
            + (f"; {summary['relocations_not_read']} POMs not read to tell whether an artifact was relocated"
               if summary.get("relocations_not_read") else "")
            + (f"; {summary['siblings_not_read']} POMs or jar listings of other modules not read"
               if summary.get("siblings_not_read") else ""))
    fixes = summary.get("fix_commits")
    if fixes and fixes["candidates_citing_a_commit"]:
        read = fixes["commits"]
        lines.append(f"             fixes: {fixes['candidates_with_fixed_classes']} of the "
                     f"{fixes['candidates_citing_a_commit']} candidates citing a GitHub commit have the classes it "
                     "changed; commits " + _listing(
                         [("read", read.get("main classes", 0)),
                          ("without main-code classes", read.get("no main-code class", 0)),
                          ("too large to read", read.get("too large", 0)), ("not found", read.get("not found", 0)),
                          ("not read yet (sync fixes again)", read.get("not read", 0))])
                     + (f", {fixes['commits_elsewhere']} of other projects not used" if fixes["commits_elsewhere"]
                        else ""))
    return lines


def _product_lines(result: dict) -> list[str]:
    lines = []
    for one in (result.get("summary") or {}).get("products") or ():
        cover = "covers" if one["total"] < 2 else "cover"
        lines.append(f"product      {one['product']} {one['version']}, named by the user: " + (
            f"{one['total']} of its {one['nvd_records']} NVD records {cover} this version, not counted above: "
            + _listing([(k.lower(), n) for k, n in one["by_severity"].items()] + [("known exploited", one["known_exploited"]),
                                                                                  ("also on a component", one["also_on_components"])])
            if one["total"] else f"none of its {one['nvd_records']} NVD records {cover} this version")
            + (f"; {one['records_without_version']} more state no version" if one["records_without_version"] else ""))
        flagged = one["flagged"]
        if flagged:
            lines.append("             of these: " + _listing([
                ("by a range without a first version", flagged.get("no_first_version", 0)),
                ("only together with another product or on a platform", flagged.get("only_together_with_another_product", 0)),
                ("disputed", flagged.get("disputed", 0))]))
    if told := products.told(result):
        lines += [f"application  {told[0]}", *(f"             {text}" for text in told[1:]), f"             {products.HINT}"]
    return lines


_VERDICT_LABEL = {"remove-malicious": "remove (malicious)", "upgrade": "upgrade on the same line",
                  "upgrade-across-major": "only across a major version", "relocated": "at new coordinates",
                  "partial": "partial",
                  "no-published-fix": "no published fix", "unverified": "not checked"}
# The summary names this many of the worst findings; the CSV and JSON have all of them.
WORST_SHOWN = 10


def gaps(result: dict) -> list[str]:
    """What a reader of one output alone would take for "none found"."""
    return [gap.text for gap in coverage.gaps(result)]


def _why_unchecked(component: dict) -> str:
    return vulns.NOT_ASKED if vulns.is_not_asked(component) else "not checked: the lookup failed"


def _unchecked(component: dict, result: dict) -> bool:
    return component.get("vulnerabilities_checked") is False or not result["options"].get("vulnerabilities", True)


def _listing(pairs) -> str:
    return ", ".join(f"{k} {n}" for k, n in pairs if n) or "none"


_EVIDENCE_TAG = {"bytecode": "bytecode", "name_rule": "by name"}


def _reach_lines(result: dict) -> list[str]:
    """How many findings the reachability search could annotate, and with what."""
    if not result["options"].get("reachability", False):
        return ["reachable    not analysed (--no-reachability)"] if "reachability" in result["options"] else []
    found = (result["summary"] or {}).get("reachability")
    if not found or not found["pairs"]:
        return []
    paths = found["potential_path"]
    by_evidence = _listing((_EVIDENCE_TAG[k], n) for k, n in found["paths_by_evidence"].items())
    kinds = found.get("no_target_because")      # not in the results of earlier versions
    without_target = " (" + _listing((reachability.NO_TARGET_SHORT.get(k, k), n) for k, n in kinds.items()) + ")" if kinds else ""
    reasons = _listing((reachability.NOT_ANALYSED_SHORT.get(k, k), f"{n}{without_target if k == 'no_target' else ''}")
                       for k, n in found["not_analysed_by_reason"].items())
    return [f"reachable    of {found['pairs']} finding-component pairs: potential path {paths}"
            + (f" ({by_evidence})" if paths else "") + f", no path found {found['no_path_found']}"
            + (f" ({found['no_path_found_if_created']} with one if a subtype were created outside the analysis)"
               if found.get("no_path_found_if_created") else "") + ", "
            f"not analysed {found['not_analysed']} ({found['not_analysed_share']:.0%})"
            + (f": {reasons}" if reasons else "")
            + (f"; {found['fix_partly_unread']} with fix commits that could not be read"
               if found.get("fix_partly_unread") else "")
            + (f"; {found['targets_partly_searched']} with targets not searched (shadowed, or held only where "
               f"there is no entry point)" if found.get("targets_partly_searched") else "")
            + (f"; {found['applications_partly_searched']} with an application holding the component not searched "
               f"(its classes unreadable, or the targets shadowed)" if found.get("applications_partly_searched")
               else ""),
            "             classes, not methods; a path is not proof of exploitability, and no path found is not proof "
            "of safety (README: Reachability)"]


def reach_across(finding: dict) -> tuple[dict | None, dict[str, int], str | None]:
    """A finding's reachability over every component it affects: the strongest annotation (a potential path, the
    one with the firmest evidence, before no path found, before not analysed), how many components got each, and
    the component the strongest is of."""
    found = [(ref, a["reachability"]) for ref, a in finding["affects"].items() if a.get("reachability")]
    counts = Counter(f["finding"] for _, f in found)

    def strength(pair):
        # FINDINGS lists them strongest first.
        f = pair[1]
        return (list(reachability.FINDINGS).index(f["finding"]),
                reachability.EVIDENCE.index(f["evidence"]) if "evidence" in f else 0)
    ref, strongest = min(found, key=strength) if found else (None, None)
    return strongest, dict(counts), ref


def _reach_tag(finding: dict) -> str | None:
    strongest, counts, _ = reach_across(finding)
    if strongest is None:
        return None
    total = sum(counts.values())
    if strongest["finding"] == "potential_path":
        if total == 1:
            return f"[path: {_EVIDENCE_TAG[strongest['evidence']]}]"
        by = Counter(a["reachability"]["evidence"] for a in finding["affects"].values()
                     if (a.get("reachability") or {}).get("finding") == "potential_path")
        shown = ", ".join(f"{_EVIDENCE_TAG[e]} in {by[e]}" for e in reachability.EVIDENCE if by[e])
        return f"[path: {shown} of {total} components]"
    if strongest["finding"] == "no_path_found":
        without = [found for a in finding["affects"].values() if (found := a.get("reachability") or {}).get("finding") == "no_path_found"]
        unread = any(found.get("fix_incomplete") for found in without)
        return ("[no path found" if counts["no_path_found"] == total else
                f"[no path found in {counts['no_path_found']} of {total} components, rest not analysed") \
            + ("; some fix commits unread" if unread else "") + ("; only partly searched]" if any(map(reachability.partly_searched, without)) else "]")
    return "[not analysed]"


def worst_findings(result: dict) -> list[dict]:
    """Malicious packages, known-exploited and critical or high findings, worst first; of one severity, those of
    components known by a trace alone after the others, and those of development dependencies alone last."""
    scopes, by_a_trace = scopes_of(result), known_by_a_trace(result)
    worst = [x for x in result["vulnerabilities"].values()
             if x["malicious"] or x["kev_date_added"] or x["severity"] in ("CRITICAL", "HIGH")]
    worst.sort(key=lambda x: (not x["malicious"], not x["kev_date_added"], SEVERITIES.index(x["severity"]),
                              dev_only(x, scopes), trace_only(x, by_a_trace), x["id"]))
    return worst


def shown_component(finding: dict) -> tuple[str, dict]:
    """The component a line about the finding names. Of a malicious finding, a package whose own record is
    malicious: one merged in only by sharing the CVE would otherwise be named beside the flag."""
    pairs = list(finding["affects"].items())
    # A result from before 1.3.1 has no flag per component, so its first component is named, as it was.
    return ([pair for pair in pairs if pair[1].get("malicious")] or pairs)[0]


def _worst(result: dict) -> list[str]:
    """The worst findings, each with what it affects; how many others there are, so that the counts add up."""
    named = {c["purl"]: c for c in result["components"]}
    families = families_of(result)
    worst, scopes, by_a_trace = worst_findings(result), scopes_of(result), known_by_a_trace(result)
    found = (result.get("summary") or {}).get("reachability") or {}
    # When no search was made at all, the reachable line says why once; a tag on every line would only repeat it.
    tagged = bool(found.get("potential_path") or found.get("no_path_found"))
    lines = []
    for x in worst[:WORST_SHOWN]:
        ref, affected = shown_component(x)
        component = named.get(ref)
        label = f"{component['name']} {component['version']}" if component else ref
        more = f" and {len(x['affects']) - 1} more" if len(x["affects"]) > 1 else ""
        fixed = finding_advice(component, x["id"], affected, families.get(component.get("upgrade_family"))) \
            + _brought_in_text(component) if component else ""
        flags = "".join((" MALICIOUS" if x["malicious"] else "", " KEV" if x["kev_date_added"] else "",
                         " [dev only]" if dev_only(x, scopes) else "", " [trace]" if trace_only(x, by_a_trace) else ""))
        reach = _reach_tag(x) if tagged else None
        if reach:
            flags += " " + reach
        lines.append(f"  {x['severity'].lower():8} {x['id']:20} {label}{more}{fixed}{flags}")
    listed = {x["id"] for x in worst}
    rest = Counter(x["severity"] for x in result["vulnerabilities"].values() if x["id"] not in listed)
    rest_text = _listing((s.lower(), rest[s]) for s in SEVERITIES if rest[s])
    hidden = len(worst) - WORST_SHOWN
    if hidden > 0 or rest:
        lines.append("  ... " + ", and ".join(part for part in (
            f"{hidden} more" if hidden > 0 else "", f"{rest_text} not listed here" if rest else "") if part)
            + " (vulnerabilities.csv)")
    return lines


def _next_fixed(component: dict, fixed: list[str]) -> str | None:
    """The first fixed release after the version in use: advisories list a fix per release line, and the
    fix on an older line (5.7.13 for a 6.1.5) is no upgrade path."""
    later = [f for f in fixed if compare(component["ecosystem"], f, component["version"]) > 0]
    return min(later, key=functools.cmp_to_key(lambda a, b: compare(component["ecosystem"], a, b)), default=None)


def _crossed(component: dict, target: str) -> str:
    crossed = crossing(component["ecosystem"], component["version"], target)
    return f" ({crossing_text(crossed)})" if crossed else ""


def finding_advice(component: dict, key: str, affected: dict, family: dict | None = None) -> str:
    """What to do about one finding: the advice for the component's release family or for the component
    itself when it speaks to this finding, else the advisory's own fixed version."""
    upgrade = component.get("upgrade")
    target = upgrade and upgrade.get("target")
    if upgrade and upgrade["verdict"] == "remove-malicious":
        return ", remove it"
    if family and family.get("target") and key in family["clears"]:
        others = len(family["members"]) - 1
        return (f", upgrade to {target_text(family)} with the other {others} {family['group']} "
                f"artifact{'' if others == 1 else 's'}"
                + _crossed(component, family["target"]))
    if target and upgrade.get("target_package") and key in upgrade["clears"]:
        return f", move to {upgrade['target_package']} {target_text(upgrade)}"
    if target and key in upgrade["clears"]:
        return f", upgrade to {target_text(upgrade)}" + _crossed(component, target)
    if upgrade and upgrade["verdict"] == "no-published-fix" and key in upgrade["remaining"]:
        return ", no published fix"
    if target and key in upgrade["remaining"]:
        return f", not fixed in {target} either"
    later = _next_fixed(component, affected["fixed"])
    if not later:
        return ""
    # Without a version list the advisory's number is all there is, and it may never have been published.
    return f", fixed in {later}" + (" (not checked against the registry)" if upgrade or affected.get("via") else "")
