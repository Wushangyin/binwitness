"""Which delivered jar depends on which: the dependencies a jar's POM declares, among the jars delivered with it.

A POM names what its project was built against, by groupId and artifactId; the delivery holds what the build
resolved. An edge is drawn where a declared dependency is one of the jars of the same unit: the innermost
archive the jar is in (a war, a Spring Boot jar, a distribution zip), the container image, or the scanned
directory; and the jar itself for the jars it carries (a Spring Boot jar's ``BOOT-INF/lib``). Versions are not
compared: the version delivered is the one the build chose.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

# Test dependencies are not shipped; whatever else is declared and delivered is used when it is there
# (a provided or optional dependency the delivery carries anyway).
_NOT_SHIPPED = {"test"}
SHIPPED = ("compile", "runtime")
# Sections whose <dependency> elements are not the project's own: managed versions, plugins' classpaths,
# profiles that may not be active.
_OTHER_SECTIONS = ("dependencyManagement", "build", "profiles", "reporting")
_LONGEST = 256      # of a groupId, artifactId or version, and of a property in one


@dataclass
class Pom:
    """What a POM states of its project, as far as it does so itself (not in a parent)."""
    group: str | None = None
    artifact: str | None = None
    packaging: str = "jar"
    parent: tuple[str, str] | None = None
    # ((groupId, artifactId), scope) without the optional ones and BOMs; None for a scope it does not state.
    dependencies: list[tuple[tuple[str, str], str | None]] = field(default_factory=list)
    managed: dict[tuple[str, str], str] = field(default_factory=dict)       # the scopes dependencyManagement gives
    # As they are written, with the properties that may be in them.
    versions: dict[tuple[str, str], str] = field(default_factory=dict)
    managed_versions: dict[tuple[str, str], str] = field(default_factory=dict)
    properties: dict[str, str] = field(default_factory=dict)


def declared(pom: str) -> list[str]:
    """``groupId:artifactId`` of the dependencies a POM declares for its project, test ones left out. A
    groupId the POM leaves to a property it does not define itself stays as written (``${netty.group}``)."""
    text, _, properties = _project(pom)
    out = []
    for (group, artifact), body in _stated(text, properties):
        name = f"{group}:{artifact}"
        if (_field(body, "scope") or "compile") not in _NOT_SHIPPED and name not in out:
            out.append(name)
    return out


def read_pom(pom: str) -> Pom:
    text, head, properties = _project(pom)
    if "<project" not in text:
        return Pom()
    above = next(iter(_blocks(text, "parent")), None)
    above = (_field(above, "groupId"), _field(above, "artifactId")) if above else None
    stated = list(_stated(text, properties))
    managed = list(_stated("".join(_blocks(_without(_uncommented(pom), "profiles", "build"), "dependencyManagement")), properties))
    versions, managed_versions = ({name: version for name, body in listed if (version := _field(body, "version"))}
                                  for listed in (stated, managed))
    return Pom(properties.get("project.groupId"), _field(head, "artifactId"), _field(head, "packaging") or "jar", above,
               [(name, _field(body, "scope")) for name, body in stated
                if _field(body, "optional") != "true" and _field(body, "type") != "pom"],
               {name: scope for name, body in managed if (scope := _field(body, "scope"))}, versions, managed_versions, properties)


def shipped(pom: str) -> list[tuple[str, str]]:
    """(groupId, artifactId) of what a POM by itself has its project shipped with."""
    stated = read_pom(pom)
    return [name for name, scope in stated.dependencies if (scope or stated.managed.get(name) or "compile") in SHIPPED]


def _uncommented(pom: str) -> str:
    return re.sub(r"<!--.*?(-->|\Z)", "", pom, flags=re.S)


def _closed(text: str, tag: str) -> tuple[str, str]:
    """``text`` up to the last end of ``tag``, and the rest: looking for the end of one that has none would read all
    the rest again for each."""
    ends = [end.end() for end in re.finditer(rf"</{tag}\s*>", text)]
    return (text[:ends[-1]], text[ends[-1]:]) if ends else ("", text)


def _blocks(text: str, tag: str) -> list[str]:
    return re.findall(rf"<{tag}>(.*?)</{tag}\s*>", _closed(text, tag)[0], re.S)


def _without(text: str, *tags: str) -> str:
    for tag in tags:
        closed, rest = _closed(text, tag)
        text = re.sub(rf"<{tag}(?=[\s/>]).*?</{tag}\s*>", "", closed, flags=re.S) + rest
    return text


def _project(pom: str) -> tuple[str, str, dict[str, str]]:
    """The project's own sections, what of them is outside any block, and the properties."""
    text = _without(_uncommented(pom), *_OTHER_SECTIONS)
    parent = next(iter(_blocks(text, "parent")), None)
    head = _without(text, "parent", "dependencies", "properties")
    parent_group = _field(parent, "groupId") if parent else None
    group = _field(head, "groupId") or parent_group
    properties = {}
    for block in _blocks(text, "properties")[:1]:
        properties.update((name, value.strip()) for name, value in re.findall(r"<([\w.-]+)>([^<]*)</\1>", block))
    for key in ("project.groupId", "pom.groupId", "groupId"):
        if group:
            properties[key] = group
    for key in ("project.parent.groupId", "parent.groupId"):
        if parent_group:
            properties[key] = parent_group
    return text, head, properties


def _stated(text: str, properties: dict[str, str]) -> Iterator[tuple[tuple[str, str], str]]:
    """(groupId, artifactId) and the text of each dependency whose artifactId is known."""
    for body in _blocks(text, "dependency"):
        body = _without(body, "exclusions")
        group, artifact = _field(body, "groupId"), _field(body, "artifactId")
        if group and artifact and "${" not in (artifact := expand(artifact, properties)):
            yield (expand(group, properties), artifact), body


def _field(body: str, name: str) -> str | None:
    match = re.search(rf"<{name}>([^<]+)</{name}>", body)
    return match.group(1).strip() or None if match else None


def expand(value: str, properties: dict[str, str]) -> str:
    def defined(reference):
        stated = properties.get(reference.group(1), "")
        return stated if 0 < len(stated) <= _LONGEST else reference.group(0)

    for _ in range(3):  # a property defined by another
        # One that refers to itself many times over grows with each round.
        if len(value) > _LONGEST:
            break
        expanded = re.sub(r"\$\{([^}]+)\}", defined, value)
        if expanded == value:
            break
        value = expanded
    return value


def unit(location: str) -> str:
    """What a jar at ``location`` is delivered with: the innermost archive it is in, the image when that is a
    container image, the scanned directory when it is in none."""
    head, separator, tail = location.rpartition("!/")
    if not separator:
        opening = location.find("/<")  # an image unpacked in a directory
        if opening >= 0 and ">" in location[opening:]:
            return location[:location.index(">", opening) + 1]
        return location.split("/", 1)[0] if "/" in location else ""
    if tail.startswith("<") and ">" in tail:
        return f"{head}!/{tail[:tail.index('>') + 1]}"
    return head


def nodes(result: dict) -> list[dict]:
    """Every delivered jar file once: its SHA-1, the coordinates it can be depended on by, its locations and the
    dependencies it declares (None when that is not known)."""
    out = []
    for component in result["components"]:
        if component["ecosystem"] != "maven":
            continue
        for file in component["files"]:
            keys = [component["name"]] + [_name_of(p) for p in file.get("also_published_as", [])
                                          if p.startswith("pkg:maven/")]
            out.append({"sha1": file["sha1"], "keys": list(dict.fromkeys(keys)), "locations": file["locations"],
                        "declared": (file.get("dependencies") or {}).get("declared"), "component": component})
    for kind in ("first_party", "unidentified"):
        for jar in result[kind]:
            if jar.get("kind", "jar") != "jar":
                continue
            coordinate = jar.get("coordinate")
            out.append({"sha1": jar["sha1"], "keys": [coordinate.rsplit(":", 1)[0]] if coordinate else [],
                        "locations": jar["locations"], "declared": (jar.get("dependencies") or {}).get("declared"),
                        "component": None})
    return out


def _name_of(maven_purl: str) -> str:
    return maven_purl[len("pkg:maven/"):].rsplit("@", 1)[0].replace("/", ":", 1)


def edges(result: dict) -> dict[str, set[str]]:
    """SHA-1 of each jar whose dependencies are known -> SHA-1s of the delivered jars it depends on."""
    found = nodes(result)
    by_unit: dict[str, dict[str, set[str]]] = {}
    for node in found:
        for location in node["locations"]:
            index = by_unit.setdefault(unit(location), {})
            for key in node["keys"]:
                index.setdefault(key, set()).add(node["sha1"])
    out = {}
    for node in found:
        if node["declared"] is None:
            continue
        targets = set()
        for location in node["locations"]:
            # Its unit, and the jars it carries itself.
            for index in (by_unit.get(unit(location), {}), by_unit.get(location, {})):
                for name in node["declared"]:
                    group, artifact = name.rsplit(":", 1)
                    if "${" not in group:
                        targets |= index.get(name, set())
                        continue
                    # A groupId from a parent's property: the artifactId, when one coordinate of the unit has it.
                    named = [key for key in index if key.rsplit(":", 1)[1] == artifact]
                    if len(named) == 1:
                        targets |= index[named[0]]
        targets.discard(node["sha1"])
        out[node["sha1"]] = targets
    return out


def attach(result: dict) -> dict:
    """Sets ``depends_on`` on components and first-party and unidentified jars (purls, and ``file:<sha1>`` for
    jars without one; None when no file of it says what it depends on); returns the summary."""
    graph = edges(result)
    ref = {}
    for component in result["components"]:
        for file in component["files"]:
            ref[file["sha1"]] = component["purl"]
    for kind in ("first_party", "unidentified"):
        for jar in result[kind]:
            ref.setdefault(jar["sha1"], f"file:{jar['sha1']}")
    for component in result["components"]:
        known = [graph[f["sha1"]] for f in component["files"] if f["sha1"] in graph]
        component["depends_on"] = sorted({ref[t] for targets in known for t in targets}) if known else None
    for kind in ("first_party", "unidentified"):
        for jar in result[kind]:
            jar["depends_on"] = sorted(ref[t] for t in graph[jar["sha1"]]) if jar["sha1"] in graph else None
    sources = [(file.get("dependencies") or {}).get("source") for c in result["components"] for file in c["files"]
               if c["ecosystem"] == "maven"]
    sources += [(jar.get("dependencies") or {}).get("source") for kind in ("first_party", "unidentified")
                for jar in result[kind] if jar.get("kind", "jar") == "jar"]
    return {"jars": len(sources), "declared_in_jar": sources.count("jar: pom.xml"),
            "from_published_pom": sum(1 for s in sources if s and s != "jar: pom.xml"),
            "not_known": sources.count(None), "edges": sum(len(t) for t in graph.values())}


def containers(location: str):
    """Locations of the archives a location sits in, outermost first: ``a.zip!/b.jar!/c.jar`` -> a.zip, a.zip!/b.jar."""
    parts = location.split("!/")
    return ("!/".join(parts[:i]) for i in range(1, len(parts)))


def input_of(location: str, names: list[str]) -> int | None:
    """Prefer the most specific input when a distinguishing path starts with another input's name."""
    # Older results used a different label for the contents of ".".
    if len(names) == 1:
        return 0
    matches = (number for number, name in enumerate(names)
               if location == name or location.startswith((f"{name}!/", f"{name}/")))
    return max(matches, key=lambda number: len(names[number]), default=None)

