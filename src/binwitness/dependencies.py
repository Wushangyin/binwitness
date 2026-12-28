"""Which delivered jar depends on which: the dependencies a jar's POM declares, among the jars delivered with it.

A POM names what its project was built against, by groupId and artifactId; the delivery holds what the build
resolved. An edge is drawn where a declared dependency is one of the jars of the same unit: the innermost
archive the jar is in (a war, a Spring Boot jar, a distribution zip), the container image, or the scanned
directory; and the jar itself for the jars it carries (a Spring Boot jar's ``BOOT-INF/lib``) and the libraries
merged into it. Versions are not compared: the version delivered is the one the build chose.

A library that was merged into a jar has its own POM there, and what it needs is looked for in that jar first: the
build merged one with the other, and may have renamed the packages of both.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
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


# groupId, artifactId, type and classifier, scope
Dependency = tuple[str, str, str, "str | None"]


@dataclass(frozen=True)
class Stated:
    """What a POM states of what its project needs, as it is written: what a property stands for may be said by the project
    that this one is the parent of, or by its own parent."""
    parent: tuple[str, str, str] | None
    dependencies: tuple[Dependency, ...]
    managed: tuple[Dependency, ...]
    properties: dict[str, str]


def stated(pom: str) -> Stated | None:
    """None for text that is no POM, or only the beginning of one."""
    text, _, properties = _project(pom)
    if not _is_whole(text):
        return None
    above = next(iter(_blocks(text, "parent")), "")
    parent = tuple(_field(above, part) for part in ("groupId", "artifactId", "version"))
    whole = _uncommented(pom)
    profiles = [_without(profile, "activation", "build", "reporting") for profile in _in_effect(whole)]
    for profile in profiles:
        properties |= _properties(profile)
    # What a profile says goes before what the project says without it, and the last profile before the others.
    profiles.reverse()
    managed = [block for one in (*profiles, _without(whole, "profiles", "build", "reporting")) for block in _blocks(one, "dependencyManagement")]
    return Stated(parent if all(parent) else None,
                  tuple(_listed("".join(_without(profile, "dependencyManagement") for profile in profiles) + text)),
                  tuple(_listed("".join(managed))), {name: value for name, value in properties.items() if len(value) <= _LONGEST})


def is_of(pom: str, coordinate: tuple[str, str, str]) -> bool:
    """Whether a POM does not say that it is another project's than ``coordinate``. A version that is left to a property may
    have been given to the build, so that it says nothing against it."""
    text, head, _ = _project(pom)
    parent = next(iter(_blocks(text, "parent")), "")
    said = (_field(head, "groupId") or _field(parent, "groupId"), _field(head, "artifactId"), _field(head, "version") or _field(parent, "version"))
    return all(not part or "${" in part or part == expected for part, expected in zip(said, coordinate))


def names(own: Stated, parents: Sequence[Stated] = ()) -> list[str]:
    """``groupId:artifactId`` of what the project of a POM depends on, with what its ``parents`` add, the nearest first; test
    ones left out. A groupId that is left to a property which none of them defines stays as written (``${netty.group}``)."""
    line = (own, *parents)
    properties = {name: value for one in reversed(line) for name, value in one.properties.items()}

    def nearest(listed) -> dict[tuple[str, str, str], str | None]:
        found = {}
        for group, artifact, kind, scope in listed:
            found.setdefault((expand(group, properties), expand(artifact, properties), expand(kind, properties)),
                             scope and expand(scope, properties))
        return found

    managed = nearest(dependency for one in line for dependency in one.managed)
    return list(dict.fromkeys(
        f"{group}:{artifact}" for (group, artifact, kind), scope in nearest(dependency for one in line for dependency in one.dependencies).items()
        if "${" not in artifact and (scope or managed.get((group, artifact, kind)) or "compile") not in _NOT_SHIPPED))


def every_name(own: Stated) -> set[str]:
    """``groupId:artifactId`` of all that a POM names beside its parent, for tests and versions too; without what it leaves to
    the properties of another."""
    listed = {f"{expand(group, own.properties)}:{expand(artifact, own.properties)}" for group, artifact, *_ in (*own.dependencies, *own.managed)}
    return {name for name in listed if "${" not in name}


def _listed(text: str) -> Iterator[Dependency]:
    for body in _blocks(text, "dependency"):
        body = _without(body, "exclusions")
        group, artifact = _field(body, "groupId"), _field(body, "artifactId")
        if group and artifact:
            yield group, artifact, f"{_field(body, 'type') or 'jar'}:{_field(body, 'classifier') or ''}", _field(body, "scope")


# "[9,)", "[1.9,]" and "!1.8", and not "1.8", "[,1.8]" or "[1.8,9)".
_FROM_THEN_ON = re.compile(r"!.*|.*,\s*[\])]")


def _in_effect(text: str) -> list[str]:
    """The profiles that a build with a current Java has: those for all Java versions from one on, and when there are none
    those that are active by default. Whether a property, a file or an operating system was there is not known."""
    of_java, by_default = [], []
    for profile in _blocks("".join(_blocks(_without(text, "build", "reporting"), "profiles")), "profile"):
        activation = next(iter(_blocks(profile, "activation")), "")
        java = _field(activation, "jdk")
        if java and _FROM_THEN_ON.fullmatch(java) and not re.search(r"<(property|os|file)[\s>]", activation):
            of_java.append(profile)
        elif _field(activation, "activeByDefault") == "true":
            by_default.append(profile)
    return of_java or by_default


def read_pom(pom: str) -> Pom:
    """What a project asks for. Unlike :func:`stated`, of the beginning of a POM what is there: it is asked for in any case."""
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
               [(name, _scope(body, properties)) for name, body in stated
                if _field(body, "optional") != "true" and _field(body, "type") != "pom"],
               {name: scope for name, body in managed if (scope := _scope(body, properties))}, versions, managed_versions, properties)


def shipped(pom: str) -> list[tuple[str, str]]:
    """(groupId, artifactId) of what a POM by itself has its project shipped with."""
    stated = read_pom(pom)
    return [name for name, scope in stated.dependencies if (scope or stated.managed.get(name) or "compile") in SHIPPED]


def _scope(body: str, properties: dict[str, str]) -> str | None:
    said = _field(body, "scope")
    return said and expand(said, properties)


def _is_whole(text: str) -> bool:
    start = text.find("<project")
    return start >= 0 and re.search(r"</project\s*>|\A<project[^<>]*/>", text[start:]) is not None


# What is in a CDATA section is text, whatever it looks like.
_NO_MARKUP = re.compile(r"<!--.*?(?:-->|\Z)|<!\[CDATA\[(.*?)(?:\]\]>|\Z)", re.S)


def _uncommented(pom: str) -> str:
    return _NO_MARKUP.sub(lambda found: (found[1] or "").replace("<", "&lt;"), pom)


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
    properties = _properties(text)
    for key in ("project.groupId", "pom.groupId", "groupId"):
        if group:
            properties[key] = group
    for key in ("project.parent.groupId", "parent.groupId"):
        if parent_group:
            properties[key] = parent_group
    return text, head, properties


def _properties(text: str) -> dict[str, str]:
    return {name: value.strip() for block in _blocks(text, "properties")[:1]
            for name, value in re.findall(r"<([\w.-]+)>([^<]*)</\1>", block)}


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


OWN_POM = "jar: pom.xml"


def nodes(result: dict) -> list[dict]:
    """Every delivered jar file once, by its SHA-1, and every library merged into one: the coordinates it can be
    depended on by, its locations and the dependencies it declares (None when that is not known). ``merged_into``: the
    SHA-1 of the jar that a library is merged into."""
    out = []
    for component in result["components"]:
        if component["ecosystem"] != "maven":
            continue
        for file in component["files"]:
            keys = [component["name"]] + [_name_of(p) for p in file.get("also_published_as", [])
                                          if p.startswith("pkg:maven/")]
            out.append({"id": file["sha1"], "keys": list(dict.fromkeys(keys)), "locations": file["locations"],
                        **_said(file), "component": component, "merged_into": None})
        for copy in component.get("merged_copies") or ():
            out.append({"id": f"{component['purl']} in {copy['jar']}", "keys": [component["name"]], "locations": [],
                        **_said(copy), "component": component, "merged_into": copy["jar"]})
    for kind in ("first_party", "unidentified"):
        for jar in result[kind]:
            if jar.get("kind", "jar") != "jar":
                continue
            coordinate = jar.get("coordinate")
            out.append({"id": jar["sha1"], "keys": [coordinate.rsplit(":", 1)[0]] if coordinate else [],
                        "locations": jar["locations"], **_said(jar), "component": None, "merged_into": None})
    return out


def _said(entry: dict) -> dict:
    stated = entry.get("dependencies") or {}
    return {"declared": stated.get("declared"), "source": stated.get("source"), "parent_not_read": bool(stated.get("parent_not_read"))}


def _name_of(maven_purl: str) -> str:
    return maven_purl[len("pkg:maven/"):].rsplit("@", 1)[0].replace("/", ":", 1)


def edges(result: dict) -> dict[str, set[str]]:
    """Each of :func:`nodes` whose dependencies are known, by its id -> the ids of those it depends on."""
    found = nodes(result)
    by_unit: dict[str, dict[str, set[str]]] = {}
    merged: dict[str, dict[str, set[str]]] = {}     # by the jar that they are merged into
    locations = {node["id"]: node["locations"] for node in found}
    for node in found:
        for index in ([by_unit.setdefault(unit(location), {}) for location in node["locations"]] if node["merged_into"] is None
                      else [merged.setdefault(node["merged_into"], {})]):
            for key in node["keys"]:
                index.setdefault(key, set()).add(node["id"])
    out = {}
    for node in found:
        if node["declared"] is None:
            continue
        jar = node["merged_into"] or node["id"]
        inside, targets = merged.get(jar, {}), set()
        # Its unit, and the jars it carries itself.
        around = [index for location in locations.get(jar, ()) for index in (by_unit.get(unit(location), {}), by_unit.get(location, {}))]
        for name in node["declared"]:
            targets |= (here := _named(name, inside))
            if not here or node["merged_into"] is None:
                targets.update(*(_named(name, index) for index in around))
        targets.discard(node["id"])
        # Of a jar with libraries merged into it, the POM that is published leaves out what was merged.
        if targets or not inside or node["source"] == OWN_POM:
            out[node["id"]] = targets
    return out


def _named(name: str, index: dict[str, set[str]]) -> set[str]:
    group, artifact = name.rsplit(":", 1)
    if "${" not in group:
        return index.get(name, set())
    # A groupId from a parent's property: the artifactId, when one coordinate of the unit has it.
    named = [key for key in index if key.rsplit(":", 1)[1] == artifact]
    return index[named[0]] if len(named) == 1 else set()


def attach(result: dict) -> dict:
    """Sets ``depends_on`` on components and first-party and unidentified jars (purls, and ``file:<sha1>`` for
    jars without one; None when no file of it says what it depends on); returns the summary."""
    graph, found = edges(result), nodes(result)
    ref = {node["id"]: node["component"]["purl"] for node in found if node["component"]}
    for kind in ("first_party", "unidentified"):
        for jar in result[kind]:
            ref.setdefault(jar["sha1"], f"file:{jar['sha1']}")
    needs: dict[str, set[str]] = {}
    for node in found:
        if node["component"] and node["id"] in graph:
            needs.setdefault(node["component"]["purl"], set()).update(ref[target] for target in graph[node["id"]])
    for component in result["components"]:
        known = needs.get(component["purl"])
        component["depends_on"] = sorted(known - {component["purl"]}) if known is not None else None
    for kind in ("first_party", "unidentified"):
        for jar in result[kind]:
            jar["depends_on"] = sorted(ref[t] for t in graph[jar["sha1"]]) if jar["sha1"] in graph else None
    sources = [node["source"] if node["id"] in graph else None for node in found if node["merged_into"] is None]
    copies = [node["id"] in graph for node in found if node["merged_into"] is not None]
    return {"jars": len(sources), "declared_in_jar": sources.count(OWN_POM),
            "from_published_pom": sum(1 for s in sources if s and s != OWN_POM),
            "not_known": sources.count(None), "edges": sum(len(t) for t in graph.values()),
            "parents_not_read": sum(node["parent_not_read"] for node in found),
            "merged_libraries": {"copies": len(copies), "declared_in_jar": sum(copies), "not_known": copies.count(False)}}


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

