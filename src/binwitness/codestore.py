"""Code store written beside ``binwitness.json`` by ``binwitness scan --keep-code``.

Code tools read only from this store and never re-read the scanned inputs. The store holds:

- ``classes.zip``: kept class files as ``<unit_id>/<internal_name>.class`` (exact bytes analysed).
- ``resources.zip``: application text resources as ``<unit_id>/<logical_path>``.
- ``index.json``: format version, unit inventory, application class decisions, chain steps, targets,
  and library packages needed by masking.
- ``names.json``: deterministic real-name -> token map (ordered by SHA-256) for the ``masked`` level.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

from binwitness import classfile, disassembly, masking, reachability
from binwitness.archive import Walker, open_zip
from binwitness.jar import file_digests

STORE_FORMAT = 2     # 1: what is merged into an application's own jar counted as public
_LAUNCHER = "org/springframework/boot/loader/"
CODE_DIR_NAME = "code"
CLASS_MAX = reachability.CLASS_MAX
RESOURCE_MAX = reachability.RESOURCE_MAX
RESOURCE_EXTENSIONS = (
    ".xml", ".properties", ".yml", ".yaml", ".json", ".conf", ".cfg", ".ini", ".factories", ".imports",
)
_ARCHIVE_EXTS = (".jar", ".war", ".ear", ".zip", ".hpi", ".jpi", ".aar", ".nar", ".kar")
_INF_DIR = re.compile(r"(?:^|/)(WEB-INF|BOOT-INF)/")
_CLASSES_DIR = re.compile(r"(?:^|/)(?:WEB-INF|BOOT-INF)/classes/")
_MR_SERVICES = re.compile(r"^META-INF/versions/[0-9]+/(?=META-INF/services/)")


class StoreError(RuntimeError):
    """Raised when a code store cannot be opened or its format is unsupported."""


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
    return "/".join(parts)


def _loose_unit_id(scope: str | None) -> str:
    seed = "" if scope is None else scope
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"loose-{digest}"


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
    log=None,
) -> Path:
    """Write ``<out>/code/`` atomically from a second walk of ``inputs`` without holding all bytecode in memory."""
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
                and not is_app_in_unit(uid, internal_name)
                and not (unit_meta[uid]["packed"] and internal_name.startswith(_LAUNCHER)))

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
    for uid, cls_internal in list(kept_classes):
        prefix = cls_internal + "$"
        for other in unit_obj[uid].classes:
            if other.startswith(prefix):
                kept_classes.add((uid, other))

    # Build jar entry -> internal_name lookup for the second walk.
    needed_jar_paths: dict[str, dict[str, str]] = {}
    for uid, internal in kept_classes:
        meta = unit_meta[uid]
        if meta["kind"] != "jar":
            continue
        unit = unit_obj[uid]
        entry_path = unit.paths.get(internal)
        if entry_path:
            needed_jar_paths.setdefault(uid, {})[entry_path] = internal

    app_jar_units = {
        uid for uid, spec in unit_app_spec.items()
        if unit_meta[uid]["kind"] == "jar" and (spec is True or (isinstance(spec, set) and bool(spec)))
    }

    code_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".{code_dir.name}.tmp-", dir=code_dir.parent))
    try:
        classes_zip_path = tmp_dir / "classes.zip"
        resources_zip_path = tmp_dir / "resources.zip"
        written_classes: dict[str, dict[str, Any]] = {}
        written_resources: dict[str, dict[str, Any]] = {}
        done_jars: set[str] = set()

        walker = Walker(
            scan_js=False,
            exclude=options.exclude,
            unpacker=options.unpacker,
            code=True,
            json_resources=True,
        )

        with (
            zipfile.ZipFile(classes_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as classes_zf,
            zipfile.ZipFile(resources_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as resources_zf,
        ):
            for path, label in zip(inputs, labels):
                with closing(walker.walk(path, label)) as walked:
                    for item in walked:
                        if item.kind == "jar":
                            sha1 = file_digests(item.source)[0]
                            if sha1 in done_jars:
                                continue
                            wanted_paths = needed_jar_paths.get(sha1)
                            want_resources = sha1 in app_jar_units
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
                                is_unproven_in_unit,
                                classes_zf,
                                resources_zf,
                                written_classes,
                                written_resources,
                            )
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
                            if entry_key in written_classes:
                                continue
                            data = item.read()
                            if len(data) > CLASS_MAX:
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
                            if res_key in written_resources:
                                continue
                            data = item.read()
                            if len(data) > RESOURCE_MAX:
                                continue
                            resources_zf.writestr(res_key, data)
                            written_resources[res_key] = {
                                "unit": uid,
                                "path": logical,
                                "size": len(data),
                            }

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
                    if base.lower().endswith(_ARCHIVE_EXTS):
                        application_jars.add(base)
        for entry in (*(result.get("first_party") or ()), *(result.get("unidentified") or ())):
            fname = entry.get("filename")
            if isinstance(fname, str) and fname:
                application_jars.add(fname)
        for inp in result.get("inputs") or ():
            name = inp.get("name")
            if isinstance(name, str) and name.lower().endswith(_ARCHIVE_EXTS):
                application_jars.add(posixpath.basename(name))
        # Collect non-public Maven component purls so masked servers never leak internal coordinates.
        application_purls: set[str] = set()
        for comp in result.get("components") or ():
            purl = comp.get("purl")
            if isinstance(purl, str) and not _is_public_coordinate(comp, verified_public_filenames):
                application_purls.add(purl)

        # Also include any non-verified archive names found inside locations (e.g. a war wrapping jars).
        for program in delivery.programs:
            if program.scope:
                base = posixpath.basename(program.scope.rstrip("/"))
                if base.lower().endswith(_ARCHIVE_EXTS) and base not in verified_public_filenames:
                    application_jars.add(base)

        # Build names.json by streaming each kept class and resource out of the zips one at a time.
        def iter_disassembled() -> Iterator[disassembly.DisassembledClass]:
            with zipfile.ZipFile(classes_zip_path, "r") as zf:
                for entry_key in sorted(written_classes):
                    data = zf.read(entry_key)
                    try:
                        yield disassembly.read(data)
                    except classfile.Malformed:
                        continue

        def iter_resource_texts() -> Iterator[tuple[str, str]]:
            with zipfile.ZipFile(resources_zip_path, "r") as zf:
                for res_key in sorted(written_resources):
                    raw = zf.read(res_key)
                    yield written_resources[res_key]["path"], raw.decode("utf-8", "replace")

        masker = masking.build_masker(
            application_classes=application_classes,
            library_packages=library_packages,
            disassembled_classes=iter_disassembled(),
            application_jars=application_jars,
            resource_entries=iter_resource_texts(),
            extra_classes=extra_classes,
            application_purls=application_purls,
        )

        # Serialise index.json and names.json.
        units_out: dict[str, dict[str, Any]] = {}
        for uid in sorted(unit_meta):
            meta = dict(unit_meta[uid])
            spec = unit_app_spec.get(uid, False)
            meta["application"] = sorted(spec) if isinstance(spec, set) else bool(spec)
            units_out[uid] = meta

        index = {
            "format": STORE_FORMAT,
            "units": units_out,
            "classes": {k: written_classes[k] for k in sorted(written_classes)},
            "resources": {k: written_resources[k] for k in sorted(written_resources)},
            "chain_steps": [list(pair) for pair in sorted(chain_steps)],
            "targets": [list(pair) for pair in sorted(targets)],
            "library_packages": sorted(library_packages),
            "application_classes": sorted(application_classes),
        }
        (tmp_dir / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1), "utf-8")
        (tmp_dir / "names.json").write_text(json.dumps(masker.to_json(), ensure_ascii=False, indent=1), "utf-8")

        _atomic_swap_dir(tmp_dir, code_dir)
        log(f"code store: {len(written_classes)} class(es), {len(written_resources)} resource(s) written to {code_dir}")
        return code_dir
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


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
):
    try:
        with open_zip(source) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if name in wanted_paths:
                    if info.file_size > CLASS_MAX:
                        continue
                    internal = wanted_paths[name]
                    entry_key = f"{sha1}/{internal}.class"
                    if entry_key in written_classes:
                        continue
                    try:
                        with zf.open(info, "r") as handle:
                            data = handle.read(CLASS_MAX + 1)
                    except (zipfile.BadZipFile, RuntimeError, OSError):
                        continue
                    if len(data) > CLASS_MAX:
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
                    if info.file_size > RESOURCE_MAX:
                        continue
                    logical = logical_resource_path(name)
                    if not logical:
                        continue
                    res_key = f"{sha1}/{logical}"
                    if res_key in written_resources:
                        continue
                    try:
                        with zf.open(info, "r") as handle:
                            data = handle.read(RESOURCE_MAX + 1)
                    except (zipfile.BadZipFile, RuntimeError, OSError):
                        continue
                    if len(data) > RESOURCE_MAX:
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


class CodeStore:
    """Read-only accessor for a scan's ``<code>`` directory."""

    def __init__(self, code_dir: Path, index: dict[str, Any], masker: masking.Masker):
        self.code_dir = code_dir
        self.index = index
        self.masker = masker
        self.units: dict[str, dict[str, Any]] = index.get("units") or {}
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
        for meta in self.classes.values():
            self.classes_by_name.setdefault(meta["class"], []).append(meta["unit"])

        self.resources_by_path: dict[str, list[str]] = {}
        for res_key, meta in self.resources.items():
            self.resources_by_path.setdefault(meta["path"], []).append(res_key)

        self._disassembly_cache: dict[tuple[str, str], disassembly.DisassembledClass] = {}
        self._resource_cache: dict[str, str] = {}

    @classmethod
    def open(cls, scan_dir: Path) -> CodeStore:
        """Open ``<scan_dir>/code`` and validate its format."""
        code_dir = scan_dir / CODE_DIR_NAME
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
        elif not isinstance(index, dict) or index.get("format") != STORE_FORMAT:
            raise StoreError(
                f"unsupported code store format {index.get('format') if isinstance(index, dict) else type(index).__name__!r}; "
                f"expected {STORE_FORMAT}"
            )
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
            entry = self.classes.get(f"{unit_id}/{internal_name}.class") or {}
            return "masked" if entry.get("unproven") else "library"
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

    def read_class_bytes(self, unit_id: str, internal_name: str) -> bytes:
        entry_key = f"{unit_id}/{internal_name}.class"
        zip_path = self.code_dir / "classes.zip"
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                info = zf.getinfo(entry_key)
                if info.file_size > CLASS_MAX:
                    raise StoreError(f"class entry {entry_key} exceeds {CLASS_MAX} bytes")
                with zf.open(info, "r") as handle:
                    data = handle.read(CLASS_MAX + 1)
                if len(data) > CLASS_MAX:
                    raise StoreError(f"class entry {entry_key} exceeds {CLASS_MAX} bytes")
                return data
        except KeyError as error:
            raise StoreError(f"class not in code store: {internal_name}") from error
        except (zipfile.BadZipFile, OSError) as error:
            raise StoreError(f"cannot read classes.zip: {error}") from error

    def disassemble(self, unit_id: str, internal_name: str) -> disassembly.DisassembledClass:
        key = (unit_id, internal_name)
        cached = self._disassembly_cache.get(key)
        if cached is not None:
            return cached
        data = self.read_class_bytes(unit_id, internal_name)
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
        text = self.read_resource_bytes(resource_key).decode("utf-8", "replace")
        self._resource_cache[resource_key] = text
        return text

    def resolve_resource_key(self, logical_path: str) -> str | None:
        """Resolve a resource path (optionally ``<unit_id>/<path>`` or logical path) to its ``resources.zip`` key."""
        if logical_path in self.resources:
            return logical_path
        clean = logical_path.lstrip("/")
        keys = self.resources_by_path.get(clean)
        if keys:
            return keys[0]
        return None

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
