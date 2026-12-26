"""What a POM says of its own project: its coordinate, its parent and its licenses, each from the place Maven takes it
from. Text that looks the same in a plugin's settings, a profile or a CDATA section says nothing of the project."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import NamedTuple

from binwitness.dependencies import expand

# The largest one that is read; Maven Central's bills of materials stay below it.
_LARGEST = 2 * 1024 * 1024
_MARKS = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"),
          (b"<\0", "utf-16-le"), (b"\0<", "utf-16-be"))
# Python knows encodings that no XML file has, some of them slow to decode.
_ENCODING = re.compile(rb"""\s*<\?xml[^>]*?\sencoding\s*=\s*["'](us-ascii|iso-8859-\d+|windows-\d+|gb2312|gbk|gb18030|big5"""
                       rb"""|shift_jis|euc-jp|euc-kr|koi8-r)["']""", re.I)
_PREDEFINED = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")


class Project(NamedTuple):
    coordinate: tuple[str, str, str] | None     # None when it leaves a part of it to what is not in the POM
    parent: tuple[str, str, str] | None         # as it is written
    licenses: str                               # their names and URLs, for licenses.detect


def decoded(raw: bytes) -> str:
    """A POM's text, by its byte order mark or the encoding it declares."""
    encoding = next((name for mark, name in _MARKS if raw.startswith(mark)), None)
    if not encoding:
        stated = _ENCODING.match(raw[:200])
        encoding = stated.group(1).decode() if stated else "utf-8"
    try:
        return raw.decode(encoding, "replace")
    except LookupError:         # windows-1, iso-8859-99
        return raw.decode("utf-8", "replace")


def project(text: str) -> Project | None:
    """None for what is not a whole POM."""
    # Entities a file defines itself can grow without end; POMs have none.
    if len(text) > _LARGEST or "<!ENTITY" in text:
        return None
    try:
        # Maven lets pass what only HTML defines, as in a developer's name (&oslash;).
        root = ET.fromstring(_PREDEFINED.sub("&amp;", text))
    except (ET.ParseError, ValueError):
        return None
    if _name(root) != "project":
        return None
    above = next(iter(_children(root, "parent")), None)
    parent = tuple(_text(above, part) for part in ("groupId", "artifactId", "version")) if above is not None else ("", "", "")
    group, artifact, version = (_text(root, "groupId") or parent[0], _text(root, "artifactId"), _text(root, "version") or parent[2])
    properties = {_name(entry): (entry.text or "").strip() for block in _children(root, "properties") for entry in block}
    properties |= {f"{prefix}{key}": value for key, value in (("parent.groupId", parent[0]), ("parent.version", parent[2]),
                                                             ("groupId", group), ("version", version))
                   if value for prefix in ("project.", "pom.", "")}
    coordinate = tuple(expand(part, properties) for part in (group, artifact, version))
    licenses = [text for block in _children(root, "licenses") for one in _children(block, "license")
                for entry in one if _name(entry) in ("name", "url") and (text := (entry.text or "").strip())]
    return Project(coordinate if all(coordinate) and not any("${" in part for part in coordinate) else None,
                   parent if all(parent) else None, " ; ".join(licenses))


def _name(element: ET.Element) -> str:
    return element.tag.rpartition("}")[2]


def _children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in element if _name(child) == name]


def _text(element: ET.Element, name: str) -> str:
    return next(((child.text or "").strip() for child in _children(element, name)), "")
