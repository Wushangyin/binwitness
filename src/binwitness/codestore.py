"""Code store written beside ``binwitness.json`` by ``binwitness scan --keep-code``.

Code tools read only from this store and never re-read the scanned inputs. The store holds:

- ``classes.zip``: kept class files as ``<unit_id>/<internal_name>.class`` (exact bytes analysed).
- ``resources.zip``: application text resources as ``<unit_id>/<logical_path>``, and the configuration files beside
  the program.
- ``jars/<sha1>.jar``: jars whole, as they were delivered: those verified as published, and those of the application
  that classes of libraries are merged into.
- ``scripts.zip``: scripts and pages by the hash of their content; index.json says where in the delivery each lies.
- ``files.json``: the names of the other files in the application's jars and wars.
- ``index.json``: format version, unit inventory, application class decisions, chain steps, targets, library packages
  needed by masking, and what was left out with the reason.
- ``names.json``: deterministic real-name -> token map (ordered by SHA-256) for the ``masked`` level.
"""
from __future__ import annotations

import bisect
import codecs
import contextlib
import hashlib
import itertools
import json
import os
import posixpath
import re
import shutil
import struct
import tempfile
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any, BinaryIO

from binwitness import classfile, disassembly, masking, pages, reachability
from binwitness.archive import CONFIG_FOLDERS, SYSTEM_ACCOUNTS, Walker, open_zip, printable
from binwitness.jar import file_digests

# 1: what is merged into an application's own jar counted as public. 2: held no whole jars, no configuration files and no
# account of what was left out. 3: no scripts and pages. Each can still be read.
STORE_FORMAT = 4
_ACCOUNTS_FOR_GAPS = (3, STORE_FORMAT)
JARS_MAX = 512 << 20            # bytes of whole jars in one store
JARS_UNPACKED_MAX = 4 << 30     # and of what is in them, which is what a search reads
CONFIG_MAX = 16 << 20           # bytes of configuration files in one store
RESOURCE_MAX = 8 << 20          # bytes of one configuration file, though the scan itself reads none above 1 MiB
LARGE_MAX = 32 << 20            # bytes of those above that in one store
FILE_NAMES_MAX = 200_000
PAGES_IN_MEMORY = 48 << 20      # characters of scripts and pages that are held decoded
_LAUNCHER = "org/springframework/boot/loader/"
BESIDE_THE_PROGRAM = "beside the program"
CODE_DIR_NAME = "code"
JARS_DIR_NAME = "jars"
CLASS_MAX = reachability.CLASS_MAX
RESOURCE_EXTENSIONS = (
    ".xml", ".properties", ".yml", ".yaml", ".json", ".conf", ".cfg", ".ini", ".factories", ".imports",
)
ARCHIVE_SUFFIXES = (".jar", ".war", ".ear", ".zip", ".hpi", ".jpi", ".aar", ".nar", ".kar")
_INF_DIR = re.compile(r"(?:^|/)(WEB-INF|BOOT-INF)/")
_CLASSES_DIR = re.compile(r"(?:^|/)(?:WEB-INF|BOOT-INF)/classes/")
_MR_SERVICES = re.compile(r"^META-INF/versions/[0-9]+/(?=META-INF/services/)")
_FOR_JAVA = re.compile(r"META-INF/versions/([0-9]+)/")
_ONE_ARGUMENT = re.compile(r"\(\[*(?:[BCDFIJSZ]|L[^;]+;)\)V")
_XML_ENCODING = re.compile(rb"""<\?xml[^>]{0,100}?\sencoding\s*=\s*["']([A-Za-z0-9._\-]{1,40})["']""")
# As a page or a script says it at its beginning: a meta tag, the directives of JSP and FreeMarker, a declaration of XML.
_CHARSET = re.compile(rb"""(?:charset|pageEncoding|<(?:\?xml|#ftl)[^>]{0,200}?\sencoding)\s*=\s*["']?\s*([A-Za-z0-9._\-]{2,40})""", re.IGNORECASE)
_AS_IN_ASCII = bytes(range(0x20, 0x5c)) + rb"\x41" + bytes(range(0x5d, 0x7f))
_BYTE_ORDER_MARKS = ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"),
                     (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))


class StoreError(RuntimeError):
    """Raised when a code store cannot be opened or its format is unsupported."""


OTHER_SCAN = ("this scan has no code store: the one beside it is of another scan into the same directory; run "
              "`binwitness scan --keep-code`")


class StoreMissing(StoreError):
    """Raised when a scan directory has no code store (written only with ``--keep-code``)."""


def is_store_resource(path: str) -> bool:
    """Whether an entry path is an application text resource kept in ``resources.zip``."""
    lower = path.lower()
    if lower.endswith((".class", ".jar", ".war", ".ear")):
        return False
    return lower.endswith(RESOURCE_EXTENSIONS) or "meta-inf/services/" in lower


def logical_resource_path(location: str) -> str:
    """Normalised resource path relative to the unit's classpath or deployment root."""
    inner = location.rsplit("!/", 1)[-1]
    inner = inner.replace("\\", "/")
    found = None
    for found in _CLASSES_DIR.finditer(inner):
        pass
    if found is not None:
        rel = inner[found.end():]
    else:
        inf = None
        for inf in _INF_DIR.finditer(inner):
            pass
        if inf is not None:
            rel = inner[inf.start():].lstrip("/")
        else:
            rel = inner.lstrip("/")
    rel = _MR_SERVICES.sub("", rel)
    parts = [part for part in rel.split("/") if part and part not in (".", "..")]
    return printable("/".join(parts))


def decoded(data: bytes, path: str) -> tuple[str, str]:
    """The text of a configuration file, and what of it cannot be relied on: "" for nothing, "letters" for those outside
    ASCII, "all" where not even its encoding is known."""
    for mark, encoding in _BYTE_ORDER_MARKS:
        if data.startswith(mark):
            return _decoded(data[len(mark):], encoding, "all")
    head = data[:400]
    if b"\0" in head:
        # Two bytes for a letter, and no mark that says so.
        for encoding, high in (("utf-16-le", head[1::2]), ("utf-16-be", head[::2])):
            if high.count(0) * 10 >= len(high) * 7:
                text, doubt = _decoded(data, encoding, "all")
                return text, "all" if "\0" in text else doubt
        return data.decode("utf-8", "replace"), "all"
    if path.lower().endswith(".xml"):
        if declared := _XML_ENCODING.match(data.lstrip()[:200]):
            try:
                return data.decode(declared.group(1).decode("ascii")), ""
            except (LookupError, UnicodeError):
                pass
        text, doubt = _decoded(data, "utf-8", "letters")
        return text, doubt if "<" in text or not text.strip() else "all"
    return _decoded(data, "utf-8", "letters")


def page_decoded(data: bytes) -> tuple[str, str]:
    """As ``decoded``, of a script or a page: what it says of its own encoding counts where it is not UTF-8."""
    text, doubt = decoded(data, "")
    if doubt == "letters" and (stated := _CHARSET.search(data[:1024])):
        name = stated[1].decode("ascii").lower()
        # What browsers take these two for: files that say so have letters of the larger one.
        name = "gb18030" if name in ("gb2312", "gbk") else name
        with contextlib.suppress(LookupError, UnicodeError):
            if _AS_IN_ASCII.decode(name) == _AS_IN_ASCII.decode("ascii"):       # it was read as such to find the name
                return data.decode(name), ""
    return text, doubt


def _decoded(data: bytes, encoding: str, doubt: str) -> tuple[str, str]:
    try:
        return data.decode(encoding), ""
    except UnicodeDecodeError:
        return data.decode(encoding, "replace"), doubt


def _config_unit_id(folder: str) -> str:
    return f"config-{hashlib.sha256(folder.encode('utf-8', 'surrogatepass')).hexdigest()[:12]}"


def _loose_unit_id(scope: str | None) -> str:
    seed = "" if scope is None else scope
    digest = hashlib.sha256(seed.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return f"loose-{digest}"


def _program_folders(locations: Iterable[str]) -> tuple[set[str], set[str]]:
    """The folders that programs lie in, by where their jars are, and with them the two above each: a jar in lib/ belongs
    to the program whose configuration is in ../conf."""
    folders = set()
    for location in locations:
        parts = location.split("!/")
        while len(parts) > 1 and parts[-2].lower().endswith((".jar", ".war", ".ear")):
            parts.pop()
        folders.add(posixpath.dirname("!/".join(parts)))
    around = set(folders)
    for folder in folders:
        for _ in range(2):
            if not folder or folder.endswith("!"):
                break
            folder = posixpath.dirname(folder)
            around.add(folder)
    return folders, around


def _config_folder(location: str, folders: set[str], around: set[str]) -> tuple[str, str] | None:
    """(folder, what the file is called from there on) of a configuration file of one of the programs, else None."""
    parts = location.split("/")
    for at, part in enumerate(parts[:-1]):
        if part in CONFIG_FOLDERS and (above := "/".join(parts[:at])) in around:
            return posixpath.join(above, part), "/".join(parts[at:])
    above = posixpath.dirname(location)
    return (above, parts[-1]) if above in folders and parts[-1] != "passwd" else None


def _package_of(internal_name: str) -> str:
    return internal_name.rsplit("/", 1)[0] if "/" in internal_name else ""


def _outer_prefixes(internal_name: str) -> Iterator[str]:
    """Yield ``internal_name`` and each enclosing class prefix separated by ``$``."""
    yield internal_name
    pos = internal_name.rfind("$")
    while pos > 0:
        yield internal_name[:pos]
        pos = internal_name.rfind("$", 0, pos)


_VERIFIED_PUBLISHED = frozenset({"identical", "repackaged", "same-artifact"})
_PUBLIC_COORDINATE_PUBLISHED = _VERIFIED_PUBLISHED | frozenset({"differs"})


def _file_published_values(comp: dict) -> set[str]:
    return {
        f["published"]
        for f in (comp.get("files") or ())
        if isinstance(f, dict) and isinstance(f.get("published"), str)
    }


def _is_public_coordinate(comp: dict, verified_filenames: set[str] | frozenset[str] = frozenset()) -> bool:
    """Whether a component's coordinate itself is known to be public (for masking purls)."""
    if comp.get("ecosystem") != "maven":
        return True
    if comp.get("vulnerabilities") or comp.get("confidence") == "trace":
        return True
    if _file_published_values(comp) & _PUBLIC_COORDINATE_PUBLISHED:
        return True
    if not comp.get("files") and verified_filenames:
        if any(host in verified_filenames for host in (comp.get("contained_in") or ())):
            return True
    return False


def _own_names(result: dict, verified_filenames: set[str]) -> tuple[set[str], set[str]]:
    """The file names of the application's jars and its coordinates, as far as the result by itself tells them."""
    jars = {entry["filename"] for key in ("first_party", "unidentified") for entry in result.get(key) or () if entry.get("filename")}
    jars |= {posixpath.basename(entry["name"]) for entry in result.get("inputs") or ()
             if (entry.get("name") or "").lower().endswith(ARCHIVE_SUFFIXES)}
    return jars, {component["purl"] for component in result.get("components") or ()
                  if not _is_public_coordinate(component, verified_filenames)}


def masker_without_store(result: dict) -> masking.Masker:
    """What masks a result that no code store belongs to. It knows the names in the result, but none that are in the code only."""
    maven = [component for component in result.get("components") or () if component.get("ecosystem") == "maven"]
    verified = {file["filename"] for component in maven for file in component.get("files") or ()
                if file.get("filename") and file.get("published") in _VERIFIED_PUBLISHED}
    jars, purls = _own_names(result, verified)
    masker = masking.build_masker(
        application_classes=set(), disassembled_classes=(), application_jars=jars, resource_entries=(), application_purls=purls,
        library_packages={component["name"].partition(":")[0].replace(".", "/") for component in maven if component["purl"] not in purls})
    masker.places.learn(result)
    return masker


def write_store(
    code_dir: Path,
    inputs: list[Path],
    labels: list[str],
    options: Any,
    delivery: reachability.Delivery,
    jars: dict[str, Any],
    loose: dict[str | None, reachability.Unit],
    items: list[dict],
    result: dict,
    requires: dict[str, list[str]],
    stored: dict[str, str],
    log=None,
) -> Path:
    """Write ``<out>/code/`` atomically from a second walk of ``inputs`` without holding all bytecode in memory.
    ``requires`` and ``stored``: see pages.Places."""
    log = log or (lambda message: None)

    # Map jar SHA-1 -> component purl, and record which jar files have positive evidence of matching a published artifact.
    sha1_to_purl: dict[str, str] = {}
    purl_to_sha1s: dict[str, set[str]] = {}
    verified_public_sha1s: set[str] = set()
    verified_public_filenames: set[str] = set()
    for item in items:
        if item.get("ecosystem") != "maven":
            continue
        ref = item["purl"]
        for file_entry in item.get("files") or ():
            sha1 = file_entry.get("sha1")
            if sha1:
                sha1_to_purl.setdefault(sha1, ref)
                purl_to_sha1s.setdefault(ref, set()).add(sha1)
                if file_entry.get("published") in _VERIFIED_PUBLISHED:
                    verified_public_sha1s.add(sha1)
                    fname = file_entry.get("filename")
                    if isinstance(fname, str) and fname:
                        verified_public_filenames.add(fname)

    # Collect every unit across delivery programs and reuse _delivery's application decision verbatim.
    unit_obj: dict[str, reachability.Unit] = {}
    unit_meta: dict[str, dict[str, Any]] = {}
    unit_app_spec: dict[str, bool | set[str]] = {}  # True = whole app, False = library, set = partly-app
    delivery_key_to_id: dict[str, str] = {}
    loose_scope_to_id: dict[str | None, str] = {}
    program_units: dict[str, set[str]] = {}  # program.label -> set of unit_ids

    for program in delivery.programs:
        prog_set = program_units.setdefault(program.label, set())
        for dkey, unit in program.units.items():
            if dkey.startswith(f"{reachability.LOOSE}:"):
                scope_raw = dkey[len(f"{reachability.LOOSE}:"):]
                scope = None if scope_raw == "None" and None in loose and loose[None] is unit else scope_raw
                uid = _loose_unit_id(scope)
                loose_scope_to_id[scope] = uid
                if uid not in unit_obj:
                    unit_obj[uid] = unit
                    unit_meta[uid] = {
                        "label": unit.label,
                        "kind": "loose",
                        "sha1": None,
                        "scope": scope,
                        "locations": [scope] if scope else [],
                        "component": None,
                        "packed": unit.packed,
                    }
            else:
                uid = dkey
                if uid not in unit_obj:
                    jar = jars.get(uid)
                    unit_obj[uid] = unit
                    unit_meta[uid] = {
                        "label": unit.label,
                        "kind": "jar",
                        "sha1": uid,
                        "scope": None,
                        "locations": sorted(jar.locations) if jar else [],
                        "filenames": sorted(jar.filenames) if jar else [unit.label],
                        "component": sha1_to_purl.get(uid),
                        "packed": unit.packed,
                        "published": uid in verified_public_sha1s,
                    }
            delivery_key_to_id[dkey] = uid
            prog_set.add(uid)

            if dkey in program.applications:
                decision = program.applications[dkey]
                prev = unit_app_spec.get(uid)
                if decision is None or prev is True:
                    unit_app_spec[uid] = True
                elif isinstance(prev, set):
                    prev.update(decision)
                else:
                    unit_app_spec[uid] = set(decision)
            elif unit_meta[uid]["kind"] == "jar" and not unit.packed and uid not in verified_public_sha1s:
                # For code access, only jars verified against a published artifact count as public libraries.
                unit_app_spec[uid] = True
            else:
                unit_app_spec.setdefault(uid, False)

    # Derive application classes and library packages across the whole delivery (before filtering kept classes).
    application_classes: set[str] = set()
    library_packages: set[str] = set()
    kept_classes: set[tuple[str, str]] = set()  # (unit_id, internal_name)

    def main_path(unit: reachability.Unit, internal: str) -> str | None:
        """The entry or location of a class; of a multi-release jar's versions the one for every Java, if there is one."""
        path = unit.paths.get(internal)
        if path and _FOR_JAVA.match(path):
            return next((name for name, _ in unit.versions.get(internal, ()) if not _FOR_JAVA.match(name)), path)
        return path

    def is_app_in_unit(uid: str, internal_name: str) -> bool:
        spec = unit_app_spec.get(uid, False)
        if spec is True:
            return True
        if isinstance(spec, set):
            return internal_name in spec
        return False

    def is_unproven_in_unit(uid: str, internal_name: str) -> bool:
        """Whether a class taken for a library's may be the application's: what is merged into a jar is told by
        names (com/acme/core for acme's own core), which is enough to look for a path but not to show the class."""
        return (unit_meta[uid]["kind"] == "jar" and uid not in verified_public_sha1s
                and not is_app_in_unit(uid, internal_name) and not is_launcher(uid, internal_name))

    def is_launcher(uid: str, internal_name: str) -> bool:
        return bool(unit_meta[uid]["packed"]) and internal_name.startswith(_LAUNCHER) and not is_app_in_unit(uid, internal_name)

    unproven: set[str] = set()
    public: set[str] = set()
    for uid, unit in unit_obj.items():
        for internal_name in unit.classes:
            if is_app_in_unit(uid, internal_name):
                application_classes.add(internal_name)
                kept_classes.add((uid, internal_name))
            elif is_unproven_in_unit(uid, internal_name):
                unproven.add(internal_name)
            else:
                public.add(internal_name)
                pkg = _package_of(internal_name)
                if pkg:
                    library_packages.add(pkg)
    # Its name is no secret when a published jar of the delivery has the class as well.
    application_classes |= unproven - public

    # Resolve chain steps, if_created chain steps, reached classes and targets from the scan result.
    def resolve_step_units(internal_name: str, in_label: str | None, app_label: str | None) -> list[str]:
        candidates = list(program_units.get(app_label, ())) if app_label else list(unit_obj)
        if not candidates:
            candidates = list(unit_obj)
        holding = [uid for uid in candidates if internal_name in unit_obj[uid].classes]
        if not holding:
            holding = [uid for uid in unit_obj if internal_name in unit_obj[uid].classes]
        if in_label:
            exact = [uid for uid in holding if unit_meta[uid]["label"] == in_label]
            if exact:
                return exact
            by_file = [uid for uid in holding if in_label in (unit_meta[uid].get("filenames") or ())]
            if by_file:
                return by_file
        return holding

    chain_steps: set[tuple[str, str]] = set()
    targets: set[tuple[str, str]] = set()
    extra_classes: set[str] = set()

    for entry in (result.get("vulnerabilities") or {}).values():
        for comp_purl, aff in (entry.get("affects") or {}).items():
            reach = aff.get("reachability")
            if not isinstance(reach, dict):
                continue
            comp_uids = purl_to_sha1s.get(comp_purl, set())
            for chain_source, app_label in (
                (reach.get("chain") or (), reach.get("application")),
                ((reach.get("if_created") or {}).get("chain") or (),
                 (reach.get("if_created") or {}).get("application")),
            ):
                for step in chain_source:
                    cls_dot = step.get("class")
                    if not isinstance(cls_dot, str):
                        continue
                    internal = cls_dot.replace(".", "/")
                    extra_classes.add(internal)
                    for uid in resolve_step_units(internal, step.get("in"), app_label):
                        chain_steps.add((uid, internal))
                        kept_classes.add((uid, internal))
                    for alt_label in step.get("also_in") or ():
                        for uid in resolve_step_units(internal, alt_label, app_label):
                            kept_classes.add((uid, internal))
            target_dots: set[str] = set()
            for r in reach.get("reached") or ():
                if isinstance(r, dict) and isinstance(r.get("class"), str):
                    target_dots.add(r["class"])
            for t in reach.get("targets") or ():
                if isinstance(t, str):
                    target_dots.add(t)
            for t_dot in target_dots:
                internal = t_dot.replace(".", "/")
                extra_classes.add(internal)
                matched_uids = [uid for uid in comp_uids if uid in unit_obj and internal in unit_obj[uid].classes]
                if not matched_uids:
                    # Shaded library targets live inside their host jar rather than a standalone component jar.
                    matched_uids = [
                        uid for uid, u in unit_obj.items()
                        if internal in u.classes and not is_app_in_unit(uid, internal)
                    ]
                for uid in matched_uids:
                    targets.add((uid, internal))
                    kept_classes.add((uid, internal))

    # Keep nested classes (Name$...) in the same unit for every kept class.
    asked_for = set(kept_classes)
    for uid in {uid for uid, _ in asked_for}:
        for other in unit_obj[uid].classes:
            if any((uid, other[:at]) in asked_for for at, character in enumerate(other) if character == "$"):
                kept_classes.add((uid, other))

    # Copied as they are: the bytes that were delivered, and no work of taking them apart.
    whole_jars = {
        uid for uid, unit in unit_obj.items() if unit_meta[uid]["kind"] == "jar" and unit_app_spec.get(uid) is not True
        and any(not is_app_in_unit(uid, name) for name in unit.classes)
        and (uid in verified_public_sha1s or any(is_unproven_in_unit(uid, name) for name in unit.classes))
    }
    # All else that such a jar has: with it a search of the libraries reads every class there is.
    kept_classes |= {(uid, name) for uid, unit in unit_obj.items() if uid not in whole_jars and unit_meta[uid]["kind"] == "jar"
                     for name in unit.classes if is_launcher(uid, name)}

    # Build jar entry -> internal_name lookup for the second walk.
    needed_jar_paths: dict[str, dict[str, str]] = {}
    for uid, internal in kept_classes:
        meta = unit_meta[uid]
        if meta["kind"] != "jar":
            continue
        unit = unit_obj[uid]
        entry_path = main_path(unit, internal)
        if entry_path:
            needed_jar_paths.setdefault(uid, {})[entry_path] = internal

    app_jar_units = {
        uid for uid, spec in unit_app_spec.items()
        if unit_meta[uid]["kind"] == "jar" and (spec is True or (isinstance(spec, set) and bool(spec)))
    }

    left_out: list[dict[str, str]] = []

    def leave_out(uid: str, kind: str, name: str, why: str):
        left_out.append({"unit": uid, "kind": kind, "name": name, "why": why})

    for uid, unit in sorted(unit_obj.items()):
        # What a jar kept whole holds is seen when it is searched.
        if not unit_app_spec.get(uid) and (uid in verified_public_sha1s or uid not in whole_jars and not unit_meta[uid]["packed"]):
            continue
        for name, why in sorted(unit.unreadable.items()):
            leave_out(uid, "class", name, why)
        for name, why in sorted(unit.unreadable_resources.items()):
            leave_out(uid, "resource", name, why)
        for internal, versions in sorted(unit.versions.items()):
            for name, _ in versions:
                if name != main_path(unit, internal) and (uid not in whole_jars or is_app_in_unit(uid, internal)):
                    leave_out(uid, "class", name, "another version of a class that was kept, for other Java versions or shadowed")

    first_gaps = len(left_out)
    beside = [place for meta in unit_meta.values() for place in (meta["locations"] if meta["kind"] == "jar" else [meta["scope"] or ""])]
    program_folders, around = _program_folders(place for place in beside if place)
    config_files: dict[str, tuple[str, str, bytes]] = {}
    system_folders: set[str] = set()
    config_size = large_size = jars_size = jars_unpacked = 0
    config_left: list[tuple[str, str, str]] = []            # folder, name, why
    file_names: dict[str, list[str]] = {}
    named: Counter[str] = Counter()
    names_kept = 0

    def name_file(uid: str, name: str):
        nonlocal names_kept
        lower = name.lower()
        if lower.endswith((".class", ".jar")):
            return
        named[uid] += 1
        if names_kept < FILE_NAMES_MAX:
            names_kept += 1
            file_names.setdefault(uid, []).append(name)

    def not_kept(size: int) -> str | None:
        """Why a configuration file of this size is not, if so."""
        nonlocal large_size
        if size > RESOURCE_MAX:
            return f"larger than {RESOURCE_MAX >> 20} MiB"
        if size > reachability.RESOURCE_MAX:
            if large_size + size > LARGE_MAX:
                return f"the configuration files above {reachability.RESOURCE_MAX >> 20} MiB reached {LARGE_MAX >> 20} MiB"
            large_size += size
        return None

    def config_unit(folder: str, name: str) -> str:
        uid = _config_unit_id(folder)
        if uid not in unit_meta:
            unit_meta[uid] = {
                # Of a fixed few, so that it can be shown at every level; where the folder is, ``scope`` says.
                "label": posixpath.basename(folder) if "/" in name else BESIDE_THE_PROGRAM,
                "kind": "config", "sha1": None, "scope": folder, "locations": [folder], "component": None, "packed": None,
            }
            unit_app_spec[uid] = True
        return uid

    def told_of(location: str):
        scope = reachability.scope_of(location)[0]
        if scope is not None and scope in loose_scope_to_id:
            name_file(loose_scope_to_id[scope], location.removeprefix(scope).lstrip("!/"))

    code_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".{code_dir.name}.tmp-", dir=code_dir.parent))
    try:
        classes_zip_path = tmp_dir / "classes.zip"
        resources_zip_path = tmp_dir / "resources.zip"
        written_classes: dict[str, dict[str, Any]] = {}
        written_resources: dict[str, dict[str, Any]] = {}
        written_sums: dict[str, int] = {}
        done_jars: set[str] = set()
        kept_whole: set[str] = set()
        for_java: dict[str, list[int]] = {}

        def is_second(key: str, kind: str, uid: str, name: str, data: bytes) -> bool:
            """Whether an entry of this key is in the store already; if it says something else, that is on record."""
            total = zlib.crc32(data)
            if key not in written_sums:
                written_sums[key] = total
                return False
            if written_sums[key] != total:
                leave_out(uid, kind, name, "a second file of the same path, which says something else")
            return True

        published = {printable(place): sha1_to_purl[sha1] for sha1 in verified_public_sha1s & jars.keys() for place in jars[sha1].locations}
        keeper = pages.Keeper(pages.Places(result, published, requires, stored), tmp_dir / "scripts.zip")
        walker = Walker(
            scan_js=False,
            exclude=options.exclude,
            unpacker=options.unpacker,
            code=True,
            json_resources=True,
            config_files=True,
            told_of=told_of,
            pages=keeper.wants,
            resource_max=RESOURCE_MAX,
        )
        (tmp_dir / JARS_DIR_NAME).mkdir()

        with (
            zipfile.ZipFile(classes_zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as classes_zf,
            zipfile.ZipFile(resources_zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as resources_zf,
        ):
            for path, label in zip(inputs, labels):
                with closing(walker.walk(path, label)) as walked:
                    for item in walked:
                        if item.kind == "jar":
                            sha1, _, size = file_digests(item.source)
                            if sha1 in done_jars:
                                continue
                            wanted_paths = needed_jar_paths.get(sha1)
                            want_resources = sha1 in app_jar_units
                            if sha1 in whole_jars:
                                done_jars.add(sha1)
                                with open_zip(item.source) as archive:
                                    unpacked = sum(info.file_size for info in archive.infolist())
                                    for_java[sha1] = sorted({int(version.group(1)) for name in archive.namelist()
                                                             if name.endswith(".class") and (version := _FOR_JAVA.match(name))})
                                if jars_size + size > JARS_MAX or jars_unpacked + unpacked > JARS_UNPACKED_MAX:
                                    leave_out(sha1, "jar", unit_meta[sha1]["label"],
                                              f"the jars kept whole reached {JARS_MAX >> 20} MiB, or "
                                              f"{JARS_UNPACKED_MAX >> 30} GiB unpacked")
                                else:
                                    jars_size += size
                                    jars_unpacked += unpacked
                                    kept = tmp_dir / JARS_DIR_NAME / f"{sha1}.jar"
                                    if isinstance(item.source, bytes):
                                        kept.write_bytes(item.source)
                                    else:
                                        shutil.copyfile(item.source, kept)
                                    kept_whole.add(sha1)
                            if not wanted_paths and not want_resources:
                                continue
                            done_jars.add(sha1)
                            _extract_from_jar(
                                sha1,
                                item.source,
                                wanted_paths or {},
                                want_resources,
                                unit_meta[sha1]["packed"],
                                is_app_in_unit,
                                lambda *of: is_unproven_in_unit(*of) or is_launcher(*of),
                                classes_zf,
                                resources_zf,
                                written_classes,
                                written_resources,
                                name_file,
                                leave_out,
                                is_second,
                                not_kept,
                            )
                        elif item.kind == "page":
                            keeper.add(item.location, item.read())
                        elif item.kind == "config":
                            if (found := _config_folder(item.location, program_folders, around)) is None:
                                continue
                            folder, name = found
                            if name == SYSTEM_ACCOUNTS:
                                system_folders.add(folder)
                                continue
                            data = item.read()
                            if why := not_kept(len(data)):
                                config_left.append((folder, name, why))
                                continue
                            if len(data) <= reachability.RESOURCE_MAX:
                                if config_size + len(data) > CONFIG_MAX:
                                    config_left.append((folder, name, f"the configuration files reached {CONFIG_MAX >> 20} MiB"))
                                    continue
                                config_size += len(data)
                            config_files[item.location] = (folder, printable(name), data)
                        elif item.kind == "class":
                            scope = reachability.scope_of(item.location)[0]
                            uid = loose_scope_to_id.get(scope)
                            if not uid:
                                continue
                            unit = unit_obj[uid]
                            internal = unit.by_path.get(item.location)
                            if not internal or item.location != unit.paths.get(internal):
                                continue
                            if (uid, internal) not in kept_classes:
                                continue
                            entry_key = f"{uid}/{internal}.class"
                            data = item.read()
                            if len(data) > CLASS_MAX:
                                leave_out(uid, "class", internal, f"larger than {CLASS_MAX >> 20} MiB")
                                continue
                            if is_second(entry_key, "class", uid, internal, data):
                                continue
                            classes_zf.writestr(entry_key, data)
                            written_classes[entry_key] = {
                                "unit": uid,
                                "class": internal,
                                "application": is_app_in_unit(uid, internal),
                            }
                        elif item.kind == "resource":
                            scope = reachability.scope_of(item.location)[0]
                            uid = loose_scope_to_id.get(scope)
                            if not uid or not is_store_resource(item.location):
                                continue
                            logical = logical_resource_path(item.location)
                            if not logical:
                                continue
                            res_key = f"{uid}/{logical}"
                            data = item.read()
                            if why := not_kept(len(data)):
                                leave_out(uid, "resource", logical, why)
                                continue
                            if is_second(res_key, "resource", uid, logical, data):
                                continue
                            resources_zf.writestr(res_key, data)
                            written_resources[res_key] = {
                                "unit": uid,
                                "path": logical,
                                "size": len(data),
                            }

            for location, (folder, name, data) in sorted(config_files.items()):
                if folder in system_folders:
                    continue
                uid = config_unit(folder, name)
                res_key = f"{uid}/{name}"
                if not is_second(res_key, "resource", uid, name, data):
                    resources_zf.writestr(res_key, data)
                    written_resources[res_key] = {"unit": uid, "path": name, "size": len(data)}

        # The scan reads no such file above 1 MiB. One that is in the store all the same is no gap of the store's, and one
        # that it did not keep either is on record once.
        accounted = {(left["unit"], logical_resource_path(left["name"])) for left in left_out[first_gaps:] if left["kind"] == "resource"}
        left_out[:first_gaps] = [left for left in left_out[:first_gaps] if left["kind"] != "resource" or not (
            (about := (left["unit"], logical_resource_path(left["name"]))) in accounted or "/".join(about) in written_resources)]
        now_because = {printable(where): why for where, why in walker.skipped_resources}
        for left in left_out[:first_gaps]:
            if left["kind"] == "resource":
                left["why"] = now_because.get(printable(left["name"]), left["why"])

        told_of = {(left["unit"], logical_resource_path(left["name"])) for left in left_out if left["kind"] == "resource"}
        for where, why in walker.skipped_resources:
            if found := _config_folder(where, program_folders, around):
                config_left.append((*found, why))
            elif (uid := loose_scope_to_id.get(reachability.scope_of(where)[0])) and is_store_resource(where):
                # The scan reads no .json, so that it has none on record.
                if (about := (uid, logical_resource_path(where))) not in told_of:
                    told_of.add(about)
                    leave_out(uid, "resource", about[1], why)
        for folder, name, why in config_left:
            if folder not in system_folders:
                leave_out(config_unit(folder, name), "resource", name, why)
        # What an analysed class was read from and the second walk did not find again: the input changed meanwhile.
        for uid, internal in sorted(kept_classes):
            if f"{uid}/{internal}.class" not in written_classes and (is_app_in_unit(uid, internal) or is_launcher(uid, internal)):
                leave_out(uid, "class", internal, "not found when the code store was written")
        for uid in sorted(whole_jars - done_jars):
            leave_out(uid, "jar", unit_meta[uid]["label"], "not found when the code store was written")
        for uid, number in sorted(named.items()):
            if more := number - len(file_names.get(uid, ())):
                leave_out(uid, "file", "", f"{more} of its file names, over the {FILE_NAMES_MAX} kept in all")

        keeper.close(_room_for_pages(inputs, tmp_dir, bool(unit_obj)), walker)

        # Collect application archive names so names.json scrubs war/jar/first-party/unidentified filenames too.
        application_jars: set[str] = set()
        for uid, spec in unit_app_spec.items():
            if spec is True or (isinstance(spec, set) and bool(spec)):
                meta = unit_meta[uid]
                if meta["kind"] == "jar":
                    application_jars.add(meta["label"])
                    for fname in meta.get("filenames") or ():
                        application_jars.add(fname)
                elif meta["scope"]:
                    base = posixpath.basename(meta["scope"].rstrip("/"))
                    if base.lower().endswith(ARCHIVE_SUFFIXES):
                        application_jars.add(base)
        jars_of_result, application_purls = _own_names(result, verified_public_filenames)
        application_jars |= jars_of_result

        # Also include any non-verified archive names found inside locations (e.g. a war wrapping jars).
        for program in delivery.programs:
            if program.scope:
                base = posixpath.basename(program.scope.rstrip("/"))
                if base.lower().endswith(ARCHIVE_SUFFIXES) and base not in verified_public_filenames:
                    application_jars.add(base)

        # Build names.json by streaming each kept class and resource out of the zips one at a time.
        def iter_disassembled() -> Iterator[disassembly.DisassembledClass]:
            with zipfile.ZipFile(classes_zip_path, "r") as zf:
                for entry_key in sorted(written_classes):
                    data = zf.read(entry_key)
                    try:
                        yield disassembly.read(data, instructions=False)
                    except classfile.Malformed:
                        continue

        def iter_resource_texts() -> Iterator[tuple[str, str]]:
            with zipfile.ZipFile(resources_zip_path, "r") as zf:
                for res_key in sorted(written_resources):
                    raw = zf.read(res_key)
                    path = written_resources[res_key]["path"]
                    yield path, decoded(raw, path)[0]

        masker = masking.build_masker(
            application_classes=application_classes,
            library_packages=library_packages,
            disassembled_classes=iter_disassembled(),
            application_jars=set(printable(list(application_jars))),
            resource_entries=iter_resource_texts(),
            extra_classes=extra_classes,
            application_purls=application_purls,
            holds_library_class=public.__contains__,
        )

        # Serialise index.json and names.json.
        units_out: dict[str, dict[str, Any]] = {}
        for uid in sorted(unit_meta):
            meta = dict(unit_meta[uid])
            spec = unit_app_spec.get(uid, False)
            meta["application"] = sorted(spec) if isinstance(spec, set) else bool(spec)
            if uid in unit_obj:
                meta["class_files"] = len(unit_obj[uid].classes) + len(unit_obj[uid].unreadable)
            units_out[uid] = meta

        index = {
            "format": STORE_FORMAT,
            "identity": result.get("identity"),
            "units": units_out,
            "classes": {k: written_classes[k] for k in sorted(written_classes)},
            "resources": {k: written_resources[k] for k in sorted(written_resources)},
            # The entry of a class in its jar, where that is not simply its name; and for which Javas the jar has others.
            "jars": {uid: {name: path for name in sorted(unit_obj[uid].paths)
                           if (path := main_path(unit_obj[uid], name)) != f"{name}.class" and not _FOR_JAVA.match(path)}
                     for uid in sorted(kept_whole)},
            "for_java": {uid: for_java[uid] for uid in sorted(kept_whole) if for_java[uid]},
            "left_out": left_out,
            "chain_steps": [list(pair) for pair in sorted(chain_steps)],
            "targets": [list(pair) for pair in sorted(targets)],
            "library_packages": sorted(library_packages),
            "application_classes": sorted(application_classes),
            "scripts": {at: keeper.kept[at] for at in sorted(keeper.kept)},
            "scripts_left_out": keeper.left_out,
        }
        (tmp_dir / "index.json").write_text(json.dumps(printable(index), ensure_ascii=False), "utf-8")
        (tmp_dir / "files.json").write_text(json.dumps(printable({uid: sorted(set(names)) for uid, names in sorted(file_names.items())}),
                                                       ensure_ascii=False), "utf-8")
        (tmp_dir / "names.json").write_text(json.dumps(masker.to_json(), ensure_ascii=False), "utf-8")

        _atomic_swap_dir(tmp_dir, code_dir)
        log(f"code store: {len(written_classes)} class(es), {len(written_resources)} resource(s), "
            f"{len(kept_whole)} whole jar(s), {len(keeper.kept)} script(s) and page(s) written to {code_dir}")
        if missing := sum(left.get("number", 1) for left in keeper.left_out):
            log(f"code store: {missing} script(s) and page(s) of the delivery not kept, which a search of them says")
        return code_dir
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


def _room_for_pages(inputs: list[Path], store: Path, has_code: bool) -> int:
    """The bytes that scripts and pages may take in a store of which the rest is written."""
    room = pages.ALL_MAX
    if has_code:
        rest = sum(path.stat().st_size for path in store.rglob("*") if path.is_file() and path.name != "scripts.zip")
        room = max(pages.BESIDE_CODE_MAX, rest // pages.OF_THE_STORE)
    delivered = 0
    for given in inputs:
        for path in (given,) if given.is_file() else _files_below(given):
            with contextlib.suppress(OSError):
                delivered += path.stat().st_size if path.is_file() else 0
            if delivered >= room:
                return room
    return delivered


def _files_below(folder: Path) -> Iterator[Path]:
    """Those behind links to folders too, as the scan reads them, and each folder once."""
    visited: set[tuple[int, int] | Path] = set()
    for current, folders, names in os.walk(folder, followlinks=True):
        here = Path(current)
        status = here.stat()
        identity = (status.st_dev, status.st_ino) if status.st_ino else here.resolve()
        if identity in visited:
            folders.clear()
            continue
        visited.add(identity)
        yield from (here / name for name in names)


def _extract_from_jar(
    sha1: str,
    source: Any,
    wanted_paths: dict[str, str],
    want_resources: bool,
    packed: str | None,
    is_app_in_unit,
    is_unproven_in_unit,
    classes_zf: zipfile.ZipFile,
    resources_zf: zipfile.ZipFile,
    written_classes: dict[str, dict[str, Any]],
    written_resources: dict[str, dict[str, Any]],
    name_file,
    leave_out,
    is_second,
    not_kept,
):
    try:
        with open_zip(source) as zf:
            # Of two entries of one name Java reads the last; and of two of one path that on the application's classpath.
            for info in sorted(reversed(zf.infolist()), key=lambda info: not _CLASSES_DIR.search(info.filename)):
                if info.is_dir():
                    continue
                name = info.filename
                if want_resources:
                    name_file(sha1, name)
                if name in wanted_paths:
                    internal = wanted_paths[name]
                    entry_key = f"{sha1}/{internal}.class"
                    if info.file_size > CLASS_MAX:
                        leave_out(sha1, "class", internal, f"larger than {CLASS_MAX} bytes, not kept")
                        continue
                    try:
                        with zf.open(info, "r") as handle:
                            data = handle.read(CLASS_MAX + 1)
                    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error) as error:
                        leave_out(sha1, "class", internal, f"cannot be read ({error.__class__.__name__})")
                        continue
                    if len(data) > CLASS_MAX:
                        leave_out(sha1, "class", internal, f"larger than {CLASS_MAX} bytes, not kept")
                        continue
                    if is_second(entry_key, "class", sha1, internal, data):
                        continue
                    classes_zf.writestr(entry_key, data)
                    written_classes[entry_key] = {
                        "unit": sha1,
                        "class": internal,
                        "application": is_app_in_unit(sha1, internal),
                        **({"unproven": True} if is_unproven_in_unit(sha1, internal) else {}),
                    }
                elif want_resources and is_store_resource(name):
                    # In a packed Spring Boot / war jar, keep resources inside WEB-INF/, BOOT-INF/ or META-INF/
                    # and skip anything inside nested lib/ directories.
                    if packed and (name.startswith("WEB-INF/lib/") or name.startswith("BOOT-INF/lib/")):
                        continue
                    if why := not_kept(info.file_size):
                        leave_out(sha1, "resource", name, why)
                        continue
                    logical = logical_resource_path(name)
                    if not logical:
                        continue
                    res_key = f"{sha1}/{logical}"
                    try:
                        with zf.open(info, "r") as handle:
                            data = handle.read(RESOURCE_MAX + 1)
                    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error) as error:
                        leave_out(sha1, "resource", name, f"cannot be read ({error.__class__.__name__})")
                        continue
                    if is_second(res_key, "resource", sha1, logical, data):
                        continue
                    resources_zf.writestr(res_key, data)
                    written_resources[res_key] = {
                        "unit": sha1,
                        "path": logical,
                        "size": len(data),
                    }
    except (zipfile.BadZipFile, OSError):
        return


def _atomic_swap_dir(src: Path, dst: Path):
    """Replace ``dst`` with ``src`` on the same filesystem without leaving a half-written directory."""
    if not dst.exists():
        os.rename(src, dst)
        return
    backup = Path(tempfile.mkdtemp(prefix=f".{dst.name}.old-", dir=dst.parent))
    backup.rmdir()
    os.rename(dst, backup)
    try:
        os.rename(src, dst)
    except Exception:
        if not dst.exists() and backup.exists():
            os.rename(backup, dst)
        raise
    shutil.rmtree(backup, ignore_errors=True)


_TABLES = {"units": dict, "classes": dict, "resources": dict, "jars": dict, "for_java": dict, "left_out": list,
           "chain_steps": list, "targets": list, "library_packages": list, "application_classes": list}
_TOLD = {"units": ("label", "kind"), "classes": ("unit", "class"), "resources": ("unit", "path"), "left_out": ("unit", "kind", "name")}


def _check_whole(code_dir: Path, index: dict[str, Any]):
    """Refuse a store of which a part is gone: a search of it would find nothing and call that complete."""
    for table, kind in _TABLES.items():
        if not isinstance(index.get(table), kind):
            raise StoreError(f"the code store at {code_dir} is damaged: index.json has no {table}")
    holding = {"classes.zip": index["classes"].keys(), "resources.zip": index["resources"].keys()}
    if index["format"] == STORE_FORMAT:
        scripts, missing = index.get("scripts"), index.get("scripts_left_out")
        if not isinstance(scripts, dict) or not isinstance(missing, list) or not all(
                isinstance(entry, dict) and isinstance(entry.get("content"), str) and isinstance(entry.get("size"), int)
                and isinstance(entry.get("of", ""), str) for entry in scripts.values()) or not all(
                isinstance(left, dict) and isinstance(left.get("name"), str) and isinstance(left.get("why"), str)
                and isinstance(left.get("number", 1), int) and isinstance(left.get("of", ""), str) for left in missing):
            raise StoreError(f"the code store at {code_dir} is damaged: what index.json says of a file is not a scan's")
        holding["scripts.zip"] = {entry["content"] for entry in scripts.values()}
    for archive_name, held in holding.items():
        try:
            with open_zip(code_dir / archive_name) as archive:
                names = set(archive.namelist())
        except (zipfile.BadZipFile, OSError) as error:
            raise StoreError(f"cannot read {archive_name} of the code store: {error}") from error
        if names != held:
            raise StoreError(f"the code store at {code_dir} is damaged: {archive_name} does not hold what index.json says")
    units = index["units"]
    for table, told in _TOLD.items():
        entries = index[table].values() if isinstance(index[table], dict) else index[table]
        if not all(isinstance(entry, dict) and all(isinstance(entry.get(key), str) for key in told) for entry in entries):
            raise StoreError(f"the code store at {code_dir} is damaged: an entry of {table} in index.json is not one")
    if (not all(isinstance(name, str) for table in ("library_packages", "application_classes") for name in index[table])
            or not all(isinstance(pair, list) and [type(one) for one in pair] == [str, str]
                       for table in ("chain_steps", "targets") for pair in index[table])):
        raise StoreError(f"the code store at {code_dir} is damaged: a list in index.json holds something else than names")
    if (not (code_dir / "files.json").is_file() or any(not (code_dir / JARS_DIR_NAME / f"{sha1}.jar").is_file() for sha1 in index["jars"])
            or not {*index["jars"], *index["for_java"], *(entry.get("unit") for table in ("classes", "resources")
                                                          for entry in index[table].values())} <= units.keys()):
        raise StoreError(f"the code store at {code_dir} is damaged: a file or a unit of it is missing")


def signature(code_dir: Path) -> tuple[tuple[str, int, int], ...]:
    """By which a store that was replaced or changed is told from the one that was read. The time of the folder of jars is
    left out: Windows gives the one before until the folder is opened, so that a new store seemed to change at once."""
    found = []
    for folder in (code_dir, code_dir / JARS_DIR_NAME):
        if folder.is_dir():
            for entry in os.scandir(folder):
                if not entry.is_dir():
                    state = entry.stat()
                    found.append((entry.name, state.st_mtime_ns, state.st_size))
    return tuple(sorted(found))


def _property_set_by(method: str, descriptor: str) -> str:
    """The property that a bean's setter is for, named as java.beans.Introspector does; "" for any other method."""
    if not method.startswith("set") or len(method) == 3 or not _ONE_ARGUMENT.fullmatch(descriptor):
        return ""
    name = method[3:]
    return name if name[:2].isupper() and len(name) > 1 else name[0].lower() + name[1:]


class ClassReader:
    """Reads many classes of a store with its archives kept open meanwhile, and no longer: where a file that is open
    cannot be replaced (Windows), a scan could not write a new store."""

    def __init__(self, store: CodeStore):
        self.store = store
        self._archives: dict[Path, zipfile.ZipFile] = {}
        self._files: dict[Path, BinaryIO] = {}

    def __enter__(self) -> ClassReader:
        return self

    def __exit__(self, *_):
        for opened in (*self._archives.values(), *self._files.values()):
            opened.close()
        self._archives.clear()
        self._files.clear()

    def archive(self, path: Path) -> zipfile.ZipFile:
        if path not in self._archives:
            try:
                self._archives[path] = open_zip(path)
            except (zipfile.BadZipFile, OSError) as error:
                raise StoreError(f"cannot read {path.name}: {error}") from error
        return self._archives[path]

    def entry_bytes(self, path: Path, entry: str | zipfile.ZipInfo) -> bytes:
        archive = self.archive(path)
        try:
            info = archive.getinfo(entry) if isinstance(entry, str) else entry
            if info.file_size > CLASS_MAX:
                raise StoreError(f"class entry {info.filename} exceeds {CLASS_MAX} bytes")
            if (data := self._sound_entry(path, info)) is not None:
                return data
            with archive.open(info) as handle:
                data = handle.read(CLASS_MAX + 1)
        except KeyError as error:
            raise StoreError(f"class not in code store: {entry}") from error
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError, zlib.error) as error:
            raise StoreError(f"cannot read {path.name}: {error}") from error
        if len(data) > CLASS_MAX:
            raise StoreError(f"class entry {info.filename} exceeds {CLASS_MAX} bytes")
        return data

    def _sound_entry(self, path: Path, info: zipfile.ZipInfo) -> bytes | None:
        """What zipfile reads, without what it sets up for each entry: a search reads a hundred thousand. None for an entry
        that is unusual or damaged, which is left to zipfile."""
        if info.flag_bits & 0x61 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) \
                or info.compress_size > CLASS_MAX:
            return None
        if path not in self._files:
            self._files[path] = open(path, "rb", buffering=1 << 18)
        file = self._files[path]
        file.seek(info.header_offset)
        header = file.read(30)
        if len(header) < 30 or header[:4] != b"PK\x03\x04":
            return None
        name_size, extra_size = struct.unpack_from("<HH", header, 26)
        name = file.read(name_size + extra_size)[:name_size]
        data = file.read(info.compress_size)
        try:
            if name != info.orig_filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437"):
                return None
            if info.compress_type == zipfile.ZIP_DEFLATED:
                data = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data, info.file_size + 1)
        except (UnicodeError, zlib.error):
            return None
        return data if len(data) == info.file_size and zlib.crc32(data) == info.CRC else None

    def class_bytes(self, unit_id: str, internal_name: str) -> bytes:
        entry_key = f"{unit_id}/{internal_name}.class"
        if entry_key not in self.store.classes and unit_id in self.store.whole_jars:
            entry = self.store.entries_in_jars()[unit_id].get(internal_name)
            if entry is None:
                raise StoreError(f"class not in code store: {internal_name}")
            return self.entry_bytes(self.store.jar_path(unit_id), entry)
        return self.entry_bytes(self.store.code_dir / "classes.zip", entry_key)

    def outline(self, unit_id: str, internal_name: str) -> classfile.Outline:
        try:
            return classfile.outline(self.class_bytes(unit_id, internal_name))
        except classfile.Malformed as error:
            raise StoreError(f"malformed class file for {internal_name}: {error}") from error


class CodeStore:
    """Read-only accessor for a scan's ``<code>`` directory."""

    def __init__(self, code_dir: Path, index: dict[str, Any], masker: masking.Masker):
        self.code_dir = code_dir
        self.index = index
        self.masker = masker
        masker.holds_library_class = self.holds_library_class
        masker.names_beside_class = self.names_beside_class
        self.units: dict[str, dict[str, Any]] = dict(index.get("units") or {})
        self.classes: dict[str, dict[str, Any]] = index.get("classes") or {}
        self.resources: dict[str, dict[str, Any]] = index.get("resources") or {}
        self.chain_steps: set[tuple[str, str]] = {
            (pair[0], pair[1]) for pair in (index.get("chain_steps") or ())
            if isinstance(pair, list) and len(pair) == 2
        }
        self.chain_step_classes: set[str] = {cls for _, cls in self.chain_steps}
        self.targets: set[tuple[str, str]] = {
            (pair[0], pair[1]) for pair in (index.get("targets") or ())
            if isinstance(pair, list) and len(pair) == 2
        }
        self.library_packages: frozenset[str] = frozenset(index.get("library_packages") or ())
        self.application_classes: frozenset[str] = frozenset(index.get("application_classes") or ())

        self.classes_by_name: dict[str, list[str]] = {}
        self.beside_the_application: Counter[str] = Counter()       # unit -> its classes here that are not the application's
        for meta in self.classes.values():
            self.classes_by_name.setdefault(meta["class"], []).append(meta["unit"])
            self.beside_the_application[meta["unit"]] += not meta.get("application")

        self.resources_by_path: dict[str, list[str]] = {}
        for res_key, meta in self.resources.items():
            self.resources_by_path.setdefault(meta["path"], []).append(res_key)

        # Of a store written by an older version it is not known what it lacks.
        self.accounts_for_gaps: bool = index.get("format") in _ACCOUNTS_FOR_GAPS
        self.left_out: list[dict[str, str]] = index.get("left_out") or []
        # By their place in the delivery. None in a store that an older version wrote.
        self.scripts: dict[str, dict[str, Any]] | None = index.get("scripts")
        self.scripts_left_out: list[dict[str, Any]] = index.get("scripts_left_out") or []
        self.whole_jars: dict[str, dict[str, str]] = dict(index.get("jars") or {})
        # A jar's classes for later Javas are units of their own beside it: what they do is not what its others do.
        self.for_java: dict[str, tuple[str, ...]] = {}
        for unit_id, versions in (index.get("for_java") or {}).items():
            self.for_java[unit_id] = tuple(f"{unit_id}!/META-INF/versions/{version}" for version in versions)
            for version_id in self.for_java[unit_id]:
                self.units[version_id] = {**self.units[unit_id], "filenames": [],
                                          "label": self.units[unit_id]["label"] + version_id.removeprefix(unit_id)}
                self.whole_jars[version_id] = {}
        self.undecoded: dict[str, str] = {}         # resource -> what of its text cannot be relied on
        self._entries_in_jars: dict[str, dict[str, str]] | None = None
        self._units_in_jars: dict[str, list[str]] | None = None
        self._names_beside: dict[str, frozenset[str]] = {}
        self._disassembly_cache: dict[tuple[str, str], disassembly.DisassembledClass] = {}
        self._resource_cache: dict[str, str] = {}
        self._sorted_scripts: list[str] | None = None
        self._references: pages.References | None = None
        self._with_classes: frozenset[str] | None = None
        self._stored_packages: dict[str, list[str]] | None = None
        self._last_masked: tuple[str, list[tuple[int, str]]] | None = None
        self._pages: dict[str, tuple[str, str]] = {}        # the content of a script or a page -> its text, what is doubtful of it
        self._pages_size = 0
        self.searches: dict[tuple, Any] = {}        # of codesearch: a page after the first is of the same answer

    @classmethod
    def open(cls, scan_dir: Path) -> CodeStore:
        """Open ``<scan_dir>/code`` and validate its format."""
        code_dir = scan_dir / CODE_DIR_NAME
        try:
            return cls._open(code_dir)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError) as error:      # not as a scan writes it
            raise StoreError(f"the code store at {code_dir} is damaged: what index.json or names.json holds is not a scan's") from error

    @classmethod
    def _open(cls, code_dir: Path) -> CodeStore:
        if not code_dir.is_dir():
            raise StoreMissing(
                "this scan has no code store; run `binwitness scan --keep-code` (or start a scan through "
                "a server with --code-access library|masked|full) to write one"
            )
        index_path = code_dir / "index.json"
        names_path = code_dir / "names.json"
        if not index_path.is_file() or not names_path.is_file():
            raise StoreError(f"code store at {code_dir} is missing index.json or names.json")
        try:
            index = json.loads(index_path.read_text("utf-8"))
        except (OSError, ValueError) as error:
            raise StoreError(f"cannot read code store index.json: {error}") from error
        if isinstance(index, dict) and index.get("format") == 1:
            if any(meta.get("kind") == "jar" and not meta.get("packed") and isinstance(meta.get("application"), list)
                   for meta in (index.get("units") or {}).values()):
                raise StoreMissing("this scan has no code store that can be used: binwitness 1.10.0 or older wrote it, "
                                   "which could take the application's own modules merged into its jar for public "
                                   "libraries; scan again with --keep-code")
        elif not isinstance(index, dict) or index.get("format") not in (2, *_ACCOUNTS_FOR_GAPS):
            raise StoreError(
                f"unsupported code store format {index.get('format') if isinstance(index, dict) else type(index).__name__!r}; "
                f"expected {STORE_FORMAT}"
            )
        if index.get("format") in _ACCOUNTS_FOR_GAPS:
            _check_whole(code_dir, index)
        try:
            names_data = json.loads(names_path.read_text("utf-8"))
            masked_purls = names_data.get("purls") or {}
            public_purls = frozenset(
                meta["component"]
                for meta in (index.get("units") or {}).values()
                if isinstance(meta, dict)
                and isinstance(meta.get("component"), str)
                and meta["component"] not in masked_purls
            )
            masker = masking.Masker.from_json(
                names_data,
                frozenset(index.get("application_classes") or ()),
                frozenset(index.get("library_packages") or ()),
                public_purls=public_purls,
            )
        except (OSError, ValueError, KeyError) as error:
            raise StoreError(f"cannot read code store names.json: {error}") from error
        return cls(code_dir, index, masker)

    @classmethod
    def of_scan(cls, scan_dir: Path, result: dict[str, Any]) -> CodeStore:
        """The code store beside a result, with the names that the result knows of the scan's folders."""
        store = cls.open(scan_dir)
        if not store.is_of(result):
            raise StoreMissing(OTHER_SCAN)
        store.masker.places.learn(result, (unit["label"] for unit in store.units.values() if unit.get("label")))
        store.number_names()
        return store

    def is_of(self, result: dict[str, Any]) -> bool:
        """Whether the scan that wrote the result wrote the store too: one without --keep-code leaves that of the scan before."""
        return self.index.get("identity") == result.get("identity")

    def is_application_class(self, unit_id: str, internal_name: str) -> bool:
        entry = self.classes.get(f"{unit_id}/{internal_name}.class")
        if entry is not None:
            return bool(entry.get("application"))
        meta = self.units.get(unit_id)
        if not meta:
            return internal_name in self.application_classes
        app = meta.get("application")
        if isinstance(app, list):
            return internal_name in app
        return bool(app)

    def is_chain_step_or_nested(self, internal_name: str, unit_id: str | None = None) -> bool:
        """Whether ``internal_name`` is a chain step of a finding of this scan, or nested inside one."""
        for prefix in _outer_prefixes(internal_name):
            if unit_id is not None and (unit_id, prefix) in self.chain_steps:
                return True
            if prefix in self.chain_step_classes:
                return True
        return False

    def required_access(self, unit_id: str, internal_name: str) -> str:
        """Minimum access level needed to read ``(unit_id, internal_name)``."""
        if not self.is_application_class(unit_id, internal_name):
            entry = self.classes.get(f"{unit_id}/{internal_name}.class")
            if entry is not None:
                return "masked" if entry.get("unproven") else "library"
            # Merged into the application's jar and on no chain: whether it is a library's, only names say.
            return "library" if self.units.get(unit_id, {}).get("published") else "full"
        if self.is_chain_step_or_nested(internal_name, unit_id):
            return "masked"
        return "full"

    def resolve_unit_for_step(
        self, internal_name: str, in_label: str | None = None, application_label: str | None = None
    ) -> str | None:
        """Find the unit holding ``internal_name`` that matches a reachability chain step."""
        units = self.classes_by_name.get(internal_name) or []
        if not units:
            return None
        if len(units) == 1:
            return units[0]
        if in_label:
            exact = [u for u in units if self.units.get(u, {}).get("label") == in_label]
            if len(exact) == 1:
                return exact[0]
            if exact:
                units = exact
            else:
                by_file = [u for u in units if in_label in (self.units.get(u, {}).get("filenames") or ())]
                if by_file:
                    units = by_file
        if application_label:
            scoped = [u for u in units if self.units.get(u, {}).get("scope") == application_label
                      or any(loc.startswith(application_label) for loc in (self.units.get(u, {}).get("locations") or ()))]
            if scoped:
                return scoped[0]
        return units[0]

    def entries_in_jars(self) -> dict[str, dict[str, str]]:
        """Of each jar kept whole, the entry of each class of it by the class's name."""
        if self._entries_in_jars is None:
            found: dict[str, dict[str, str]] = {unit_id: {} for unit_id in self.whole_jars}
            for unit_id, elsewhere in self.whole_jars.items():
                if "!" in unit_id:
                    continue
                try:
                    with open_zip(self.jar_path(unit_id)) as archive:
                        names = archive.namelist()
                except (zipfile.BadZipFile, OSError) as error:
                    raise StoreError(f"cannot read the jar {unit_id} of the code store: {error}") from error
                taken = set(elsewhere.values())
                for name in names:
                    if not name.endswith(".class") or name.endswith("module-info.class") or name in taken:
                        continue
                    if version := _FOR_JAVA.match(name):
                        if (version_id := f"{unit_id}!/META-INF/versions/{int(version.group(1))}") in found:
                            found[version_id][name[version.end():].removesuffix(".class")] = name
                    elif not name.startswith(("META-INF/", "WEB-INF/", "BOOT-INF/")):
                        found[unit_id][name.removesuffix(".class")] = name
                found[unit_id].update(elsewhere)
            self._entries_in_jars = found
        return self._entries_in_jars

    def holds_library_class(self, internal_name: str) -> bool:
        return any(not entry.get("application") and not entry.get("unproven")
                   for unit_id in self.classes_by_name.get(internal_name, ())
                   for entry in (self.classes[f"{unit_id}/{internal_name}.class"],)) or \
            any(internal_name in entries for unit_id, entries in self.entries_in_jars().items()
                if self.units.get(unit_id, {}).get("published"))

    def names_beside_class(self, internal_name: str) -> frozenset[str]:
        """The strings and the properties of all classes in the published jars that have this one: a servlet reads a parameter
        by a string, or as Spring's do has it set through a method of its name."""
        if internal_name not in self._names_beside:
            names: set[str] = set()
            with self.reader() as reader:
                for unit_id, entries in self.entries_in_jars().items():
                    if internal_name not in entries or not self.units.get(unit_id, {}).get("published"):
                        continue
                    for name in entries:
                        try:
                            data = reader.class_bytes(unit_id, name)
                            names.update(classfile.strings(data))
                            names.update(_property_set_by(method, descriptor) for method, descriptor, _ in classfile.outline(data).methods)
                        except (StoreError, classfile.Malformed):
                            continue
            self._names_beside[internal_name] = frozenset(names - {""})
        return self._names_beside[internal_name]

    def number_names(self):
        """Give the names in the files of a store of 1.11.0 their tokens now, in the order of the files: it has none for some of
        them, and one made when it is first met would be another in the next session."""
        if self.accounts_for_gaps:
            return
        for key in sorted(self.resources):
            with contextlib.suppress(StoreError):
                self.masker.mask_resource_lines(self.resources[key]["path"], self.read_resource_text(key))

    def jar_path(self, unit_id: str) -> Path:
        return self.code_dir / JARS_DIR_NAME / f"{unit_id.partition('!')[0]}.jar"

    def units_holding(self, internal_name: str) -> list[str]:
        """The units with a copy of the class: those that keep it for itself first, then the jars kept whole."""
        if self._units_in_jars is None:
            holding: dict[str, list[str]] = {}
            for unit_id, entries in self.entries_in_jars().items():
                for name in entries:
                    holding.setdefault(name, []).append(unit_id)
            self._units_in_jars = holding
        first = self.classes_by_name.get(internal_name) or []
        return [*first, *(unit for unit in self._units_in_jars.get(internal_name, ()) if unit not in first)]

    def unit_name(self, unit_id: str) -> str:
        """What a client calls a unit: its label, numbered where several have it."""
        label = self.units.get(unit_id, {}).get("label", unit_id)
        same = sorted(unit for unit, meta in self.units.items() if meta.get("label") == label)
        return f"{label} ({same.index(unit_id) + 1})" if len(same) > 1 and unit_id in same else label

    def units_named(self, name: str) -> list[str]:
        """The units that a client can mean: one by ``unit_name`` or its SHA-1, else all that have the label or file name."""
        clean = name.strip()
        if clean in self.units:
            return [clean]
        numbered = [unit for unit in self.units if self.unit_name(unit) == clean]
        return numbered or sorted(unit for unit, meta in self.units.items()
                                  if clean == meta.get("label") or clean in (meta.get("filenames") or ()))

    def file_names(self) -> dict[str, list[str]]:
        """unit -> the files in it that are neither classes nor jars; empty for a store of an older version."""
        path = self.code_dir / "files.json"
        try:
            files = json.loads(path.read_text("utf-8")) if path.is_file() else {}
        except (OSError, ValueError) as error:
            raise StoreError(f"cannot read code store files.json: {error}") from error
        if not isinstance(files, dict) or not all(isinstance(names, list) for names in files.values()):
            raise StoreError("files.json of the code store is damaged")
        return files

    def read_class_bytes(self, unit_id: str, internal_name: str) -> bytes:
        with self.reader() as reader:
            return reader.class_bytes(unit_id, internal_name)

    def reader(self) -> ClassReader:
        return ClassReader(self)

    def disassemble(self, unit_id: str, internal_name: str, reader: ClassReader | None = None) -> disassembly.DisassembledClass:
        key = (unit_id, internal_name)
        cached = self._disassembly_cache.get(key)
        if cached is not None:
            return cached
        data = (reader.class_bytes if reader else self.read_class_bytes)(unit_id, internal_name)
        try:
            parsed = disassembly.read(data)
        except classfile.Malformed as error:
            raise StoreError(f"malformed class file for {internal_name}: {error}") from error
        self._disassembly_cache[key] = parsed
        return parsed

    def read_resource_bytes(self, resource_key: str) -> bytes:
        zip_path = self.code_dir / "resources.zip"
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                info = zf.getinfo(resource_key)
                if info.file_size > RESOURCE_MAX:
                    raise StoreError(f"resource {resource_key} exceeds {RESOURCE_MAX} bytes")
                with zf.open(info, "r") as handle:
                    data = handle.read(RESOURCE_MAX + 1)
                if len(data) > RESOURCE_MAX:
                    raise StoreError(f"resource {resource_key} exceeds {RESOURCE_MAX} bytes")
                return data
        except KeyError as error:
            raise StoreError(f"resource not in code store: {resource_key}") from error
        except (zipfile.BadZipFile, OSError) as error:
            raise StoreError(f"cannot read resources.zip: {error}") from error

    def read_resource_text(self, resource_key: str) -> str:
        cached = self._resource_cache.get(resource_key)
        if cached is not None:
            return cached
        data = self.read_resource_bytes(resource_key)
        # The names of an older store were made from what it read: with another text they would not cover it.
        text, doubt = decoded(data, self.resources[resource_key]["path"]) if self.accounts_for_gaps else \
            (data.decode("utf-8", "replace"), "")
        if doubt:
            self.undecoded[resource_key] = doubt
        self._resource_cache[resource_key] = text
        return text

    def masked_lines(self, resource_key: str) -> list[tuple[int, str]]:
        """A configuration file as it is masked. The last one is held: of a large one that takes seconds, for each page of it."""
        if (last := self._last_masked) is None or last[0] != resource_key:
            last = resource_key, self.masker.mask_resource_lines(self.resources[resource_key]["path"], self.read_resource_text(resource_key))
            self._last_masked = last
        return last[1]

    def page_text(self, location: str, reader: ClassReader | None = None) -> tuple[str, str]:
        """The text of a script or a page, and what of it cannot be relied on, as ``page_decoded`` has it."""
        content = self.scripts[location]["content"]
        if (known := self._pages.get(content)) is None:
            with contextlib.nullcontext(reader) if reader else self.reader() as opened:
                known = page_decoded(opened.entry_bytes(self.code_dir / "scripts.zip", content))
            if self._pages_size + len(known[0]) > PAGES_IN_MEMORY:
                self._pages.clear()
                self._pages_size = 0
            self._pages[content] = known
            self._pages_size += len(known[0])
        return known

    def scripts_in(self, place: str) -> list[str]:
        """The scripts and pages that are kept of a folder or an archive, or the one at that place."""
        if self._sorted_scripts is None:
            self._sorted_scripts = sorted(self.scripts or ())
        found = [place] if place in (self.scripts or ()) else []
        for front in (f"{place}/", f"{place}!/"):
            first = bisect.bisect_left(self._sorted_scripts, front)
            found.extend(itertools.takewhile(lambda at: at.startswith(front), itertools.islice(self._sorted_scripts, first, None)))
        return found

    def stored_packages(self) -> dict[str, list[str]]:
        """The purl of an installed npm package -> the folders that Yarn keeps it in, which are not the one of its name."""
        if self._stored_packages is None:
            found: dict[str, set[str]] = {}
            for at, entry in (self.scripts or {}).items():
                if "of" in entry and (folder := pages.stored_folder(at)):
                    found.setdefault(entry["of"], set()).add(folder)
            self._stored_packages = {purl: sorted(folders) for purl, folders in found.items()}
        return self._stored_packages

    def jars_with_classes(self) -> frozenset[str]:
        """The places of the units that hold classes."""
        if self._with_classes is None:
            self._with_classes = frozenset(at for meta in self.units.values() if meta.get("class_files") for at in meta.get("locations") or ())
        return self._with_classes

    def script_references(self) -> pages.References:
        """What the pages that are kept name with src=, read once."""
        if self._references is None:
            with self.reader() as reader:
                self._references = pages.References(self.scripts or (), lambda at: self._page_or_nothing(at, reader),
                                                    [left["name"] for left in self.scripts_left_out if left["name"]])
        return self._references

    def _page_or_nothing(self, location: str, reader: ClassReader) -> str:
        try:
            return self.page_text(location, reader)[0]
        except StoreError:
            return ""

    def pages_named(self, name: str) -> list[str]:
        """The scripts and pages that ``name`` can mean: one if it is a whole place, or the end of one that no other has."""
        clean = name.strip()
        if clean in (self.scripts or ()):
            return [clean]
        ending = "/" + clean.lstrip("/")
        return sorted(at for at in self.scripts or () if at.endswith(ending))

    def resource_name(self, resource_key: str) -> str:
        """What a client calls a resource: its path, and before it the jar where more than one holds a file of that path."""
        path = self.resources[resource_key]["path"]
        keys = self.resources_by_path[path]
        if len(keys) == 1:
            return path
        return f"{self.unit_name(self.resources[resource_key]['unit'])}!/{path}"

    def resource_keys(self, name: str) -> list[str]:
        """The resources that ``name`` can mean: one if it is a name of ``resource_name`` or a path that only one has."""
        clean = name.strip().lstrip("/")
        keys = self.resources_by_path.get(clean)
        if keys:
            return sorted(keys)
        for path, keys in self.resources_by_path.items():
            if clean.endswith(f"!/{path}"):
                holders = self.units_named(clean.removesuffix(f"!/{path}"))
                if exact := [key for key in keys if self.resources[key]["unit"] in holders]:
                    return sorted(exact)
        return []

    def iter_application_classes(self) -> Iterator[tuple[str, str]]:
        """Yield ``(unit_id, internal_name)`` for every application class in the store."""
        for entry_key in sorted(self.classes):
            meta = self.classes[entry_key]
            if meta.get("application"):
                yield meta["unit"], meta["class"]

    def iter_resources(self) -> Iterator[tuple[str, str, str]]:
        """Yield ``(resource_key, logical_path, text)`` for every resource in the store."""
        for res_key in sorted(self.resources):
            meta = self.resources[res_key]
            yield res_key, meta["path"], self.read_resource_text(res_key)
