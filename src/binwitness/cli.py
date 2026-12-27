"""Command line: binwitness scan, compare, crosscheck, products, cache, db and mcp."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from binwitness import __version__, basis, carried, codestore, comparison, evidence, products, progress, reviews
from binwitness.crosscheck import CLASSES, crosscheck, load_other
from binwitness.localdb import (DATASETS, GROUPS, HASHES_REFRESH_DAYS, STALE_DAYS, LocalDb, SyncError,
                                default_db_dir, expand)
from binwitness.maven import CENTRAL
from binwitness.net import Net, default_cache_dir
from binwitness.output import render_summary, write_all
from binwitness.scan import STATED_OF_ITSELF, Options, scan
from binwitness.uncovered import first_few, missing_dependencies, packed_unknown, projects_and_packages, without_metadata, without_version
from binwitness.vulns import SEVERITIES

DESCRIPTION = ("Evidence-backed software composition analysis for delivered binaries: jars, wars, container images "
               "and front-end builds.")
# What a --fail-on gate cannot vouch for: components it could not name, or could not look up.
UNCHECKED = ("jars_not_looked_up", "scripts_not_looked_up", "files_not_read", "lockfiles_not_read", "vulnerabilities_not_checked")


def _not_vouched_for(result: dict) -> list[str]:
    """What a gate that passes says nothing about: what was found in the inputs and has no version, or no name, to look
    up. It does not fail the gate, which would then fail on every scan of such a project."""
    unrated = [v["id"] for v in result["vulnerabilities"].values() if v["severity"] == "UNKNOWN"]
    jars = len(result["unidentified"])
    lists = result["summary"]["incomplete"].get("requirements_not_looked_up")
    files, folders = projects_and_packages(result["not_covered"])
    return ([f"{len(unrated)} finding{'' if len(unrated) == 1 else 's'} whose advisories state no severity "
             f"({first_few(unrated)})"] if unrated else []) + [
        f"what the {ecosystem} project files ask for" for ecosystem in files] + (
        [without_metadata(folders)] if folders else []) + missing_dependencies(result) + (
        [f"what {lists} package{' of the requirements files brings' if lists == 1 else 's of the requirements files bring'} in"] if lists else []) + [
        text.partition(", not looked up")[0] for text in without_version(result)] + packed_unknown(result) + (
        [f"{jars} jar{'' if jars == 1 else 's'} that could not be identified"] if jars else [])


def _at_least_one(text: str) -> int:
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def _network_arguments(parser: argparse.ArgumentParser):
    group = parser.add_argument_group("network")
    group.add_argument("--offline", action="store_true",
                       help="no network: answer from local datasets and the response cache (what neither holds is "
                            "reported, not fetched)")
    group.add_argument("--max-age", type=float, default=12.0, metavar="HOURS",
                       help="refetch vulnerability data older than this (default 12)")
    group.add_argument("--cache-dir", type=Path, default=None,
                       help=f"response cache (default {default_cache_dir()}, or $BINWITNESS_CACHE)")
    _workers_argument(group)
    _mirror_argument(group)


def _workers_argument(parser):
    parser.add_argument("--workers", type=_at_least_one, default=16, help="parallel lookups (default 16)")


def _mirror_argument(parser):
    parser.add_argument("--maven-mirror", metavar="URL",
                        help="fetch Maven Central files (checksums, POMs, jar directories) from this mirror of it; "
                             "hash search and deps.dev are unaffected")


def _lookup_arguments(parser: argparse.ArgumentParser):
    group = parser.add_argument_group("local datasets")
    group.add_argument("--lookup", choices=("auto", "local", "online"), default="auto",
                       help="auto: datasets synced with `binwitness db sync` first, online services for the rest "
                            "(default); local: never use the network, only local datasets and the response "
                            "cache (same as --offline); online: ignore local datasets (with --offline: replay "
                            "an earlier online scan from the cache)")
    _db_dir_argument(group)


def _db_dir_argument(parser):
    parser.add_argument("--db-dir", type=Path, default=None,
                        help=f"local datasets (default {default_db_dir()}, or $BINWITNESS_DB)")


def _mirrors(args) -> dict[str, str]:
    return {CENTRAL: args.maven_mirror.rstrip("/")} if args.maven_mirror else {}


def _net(args, offline: bool | None = None) -> Net:
    return Net(cache_dir=args.cache_dir or default_cache_dir(), offline=args.offline if offline is None else offline,
               max_age_hours=args.max_age, mirrors=_mirrors(args))


def _minute(stamp: str | None) -> str:
    # Publishers state UTC with anything from no fraction to nanoseconds; minutes are enough to judge age. Some
    # date their data by the day only (spring.io's advisories).
    if stamp and len(stamp) >= 16:
        return f"{stamp[:10]} {stamp[11:16]} UTC"
    return stamp if stamp and len(stamp) == 10 else "?"


def _hashes_detail(row: dict, hashes_every: float) -> str:
    """How the hash index is made up, so a user can tell what the next sync will download."""
    base = row.get("base_as_of") or row["data_as_of"]
    renewal = datetime.fromisoformat(base[:19]).replace(tzinfo=timezone.utc) + timedelta(days=hashes_every)
    if row.get("chunk") is None:
        additions = "not applied yet; the next sync applies them"
    else:
        additions = (f"up to #{row['chunk']} ({row.get('recent_records') or 0:,} records), checked "
                     f"{(row.get('checked') or '?')[:10]}")
    return f"base {base[:10]}, replaced after {renewal:%Y-%m-%d}; Maven Central additions {additions}"


def _database(args) -> int:
    db = LocalDb(args.db_dir)
    if args.action == "status":
        print(f"{db.directory}")
        rows = db.status()
        for row in rows:
            if row["installed"]:
                print(f"  {row['name']:13} {row['bytes'] / 2**20:8.1f} MB  {row['records'] or 0:>11,} records  "
                      f"data as of {_minute(row['data_as_of'])}  synced {_minute(row['synced'])}")
                if row["name"] == "maven-hashes":
                    print(f"  {'':13} {_hashes_detail(row, args.hashes_every)}")
                if row["name"] == "nvd" and not row["layout_current"]:
                    print(f"  {'':13} stored by an earlier version: the next sync downloads it again (about 235 MB)")
                if row["name"] == "cvelist":
                    print(f"  {'':13} {row['kept'] or 0:,} kept with their text, {row['links'] or 0:,} product names "
                          f"learned" + (f"; {row['bodies_not_fetched']:,} texts not fetched yet: sync cvelist again"
                                        if row["bodies_not_fetched"] else ""))
                if row["name"] == "fixes":
                    outdated = row["commits_outdated"]
                    print(f"  {'':13} {row['commits'] or 0:,} commits read" + (
                        f", {outdated:,} of them in a form this version no longer uses: the next sync reads "
                        f"{'it' if outdated == 1 else 'those'} again" if outdated else "") + (
                        f"; {row['commits_not_read']:,} not fetched yet: sync fixes again" if row["commits_not_read"]
                        else ""))
            else:
                print(f"  {row['name']:13} not installed ({row['download']}): {row['description']}")
        groups = "; ".join(f"{group} = {' '.join(members)}" for group, members in GROUPS.items())
        print(f"groups: {groups}")
        stale = [row["name"] for row in rows if row["installed"] and
                 (datetime.now(timezone.utc) - datetime.fromisoformat(row["synced"])).days > STALE_DAYS]
        if stale:
            print(f"last synced more than {STALE_DAYS} days ago: {' '.join(stale)}; run `binwitness db sync`")
        if not any(row["installed"] for row in rows):
            print("nothing installed yet; `binwitness db sync java` (about 1 GB) covers most Java lookups")
        return 0
    try:
        names = expand(args.datasets) if args.datasets else db.installed()
    except ValueError as error:
        print(f"binwitness db: {error}", file=sys.stderr)
        return 2
    try:
        if args.action == "remove":
            db.remove(names)
            print(f"removed {', '.join(names)}")
            return 0
        if names:
            outcomes = db.sync(names, full=args.full, hashes_every=args.hashes_every,
                               log=progress.stderr())
    except SyncError as error:
        print(f"binwitness db: {error}", file=sys.stderr)
        return 1
    if not names:
        print("no dataset installed yet; name the ones to sync:", file=sys.stderr)
        for name, dataset in DATASETS.items():
            print(f"  {name:13} {dataset.size:30} {dataset.description}", file=sys.stderr)
        print(f"  or a group: {', '.join(GROUPS)}", file=sys.stderr)
        return 2
    for name, outcome in outcomes.items():
        print(f"{name}: {outcome}")
    return 1 if any(o.startswith("failed") for o in outcomes.values()) else 0


def _products(parser: argparse.ArgumentParser, args) -> int:
    store = LocalDb.open(args.db_dir)
    if store is None or not store.has("nvd"):
        parser.error("the names come from the local nvd dataset, which is not installed (binwitness db sync nvd)")
    found = products.find(store, args.text)
    as_of = f"in NVD's records of {(store.data_as_of('nvd') or '?')[:10]}"
    if not found:
        print(f"no product or vendor {as_of} has {args.text!r} in its name", file=sys.stderr)
        return 1
    for vendor, product, records in found[:args.limit]:
        print(f"{records:6} record{' ' if records == 1 else 's'}  {products.written(vendor, product)}")
    if len(found) > args.limit:
        print(f"       ... {len(found) - args.limit} more (--limit)")
    print(f"for a scan: --product {products.written(*found[0][:2])}:VERSION ({as_of})", file=sys.stderr)
    return 0


def _wanted(parser: argparse.ArgumentParser, args) -> int:
    if args.out.is_dir():
        parser.error(f"--out {args.out} is a directory; give the name of the list to write")
    try:
        result = comparison.load(args.result)
    except ValueError as error:
        parser.error(str(error))
    db = LocalDb.open(args.db_dir)
    if db is None or not db.has("maven-hashes"):
        print("binwitness cache: without the maven-hashes dataset (binwitness db sync maven-hashes) nothing tells the "
              "public artifacts from private ones; no list was written", file=sys.stderr)
        return 2
    cache = Net(cache_dir=args.cache_dir or default_cache_dir(), offline=True, mirrors=_mirrors(args))
    artifacts, not_public = carried.wanted(result, db, cache)
    if not_public:
        # All of them: the ones to add by hand are among these.
        print(f"left out {len(not_public)} that the maven-hashes dataset does not list, so that no private one goes out; "
              "add a line for one that you know to be public:", *not_public, sep="\n  ", file=sys.stderr)
    # Also when there is nothing to ask for: a list from before would still be taken for this one.
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(carried.written(artifacts, __version__), "utf-8")
    if not artifacts:
        print("nothing to look up: the scan or the cache has every license and published POM of the other artifacts"
              if not_public else "nothing to look up: the scan or the cache has every license and published POM")
        return 0
    print(f"wrote {args.out}", file=sys.stderr)
    count = {need: sum(need in needs for needs in artifacts.values()) for need in carried.ASKED}
    print(f"{len(artifacts)} public artifact{'' if len(artifacts) == 1 else 's'} to look up: {count[carried.LICENSE]} without a "
          f"license, {count[carried.POM]} without the POM that states their dependencies")
    return 0


def _fetch(parser: argparse.ArgumentParser, args) -> int:
    try:
        artifacts = carried.read(args.list.read_bytes().decode("utf-8-sig"))
    except (OSError, ValueError) as error:
        parser.error(f"cannot read {args.list}: {error}")
    if not artifacts:
        parser.error(f"{args.list} lists no artifact")
    _output_directory(parser, args.out)
    net = Net(cache_dir=args.out, mirrors=_mirrors(args))
    with progress.stderr().work("published licenses and POMs", "artifacts", doing="reading") as work:
        found, asked, failed = carried.fetch(artifacts, net, args.workers, work.counting)
    for need, label in ((carried.LICENSE, "licenses"), (carried.POM, "POMs")):
        if asked[need]:
            print(f"{label}: {found[need]} of {asked[need]} found")
    if failed:
        print(f"binwitness cache: {len(failed)} lookup{'' if len(failed) == 1 else 's'} failed ({failed[0]}); the same "
              "command again asks for what is missing", file=sys.stderr)
    print(f"take {args.out} to the machine without internet access, and scan there again with --offline --cache-dir "
          f"{args.out.name}" + (f" --maven-mirror {args.maven_mirror}" if args.maven_mirror else ""))
    return 1 if failed else 0


def _repositories(parser: argparse.ArgumentParser, urls: list[str]) -> tuple[str, ...]:
    repositories = tuple(dict.fromkeys(url.rstrip("/") for url in urls))
    if any(not url.startswith(("https://", "http://")) for url in repositories):
        parser.error("--maven-repo takes an http(s) URL")
    return repositories


def _serve(parser: argparse.ArgumentParser, args) -> int:
    from binwitness import mcp_server
    for root in args.root:
        if not root.is_dir():
            parser.error(f"--root {root} is not a directory")
    config = mcp_server.Config(
        lookup="local" if args.offline else args.lookup, roots=tuple(args.root),
        results=args.results or mcp_server.default_results_dir(), allow_class_search=args.allow_class_search,
        code_access=args.code_access,
        cache_dir=args.cache_dir, db_dir=args.db_dir, maven_mirror=args.maven_mirror,
        maven_repos=_repositories(parser, args.maven_repo), workers=args.workers, max_age=args.max_age)
    try:
        server = mcp_server.build_server(mcp_server.Service(config))
    except ImportError as error:
        if (error.name or "").split(".")[0] not in ("mcp", "pydantic", "anyio"):
            raise
        print('binwitness mcp needs the MCP SDK: pip install "binwitness[mcp]" (or, installed with pipx: '
              'pipx install --force "binwitness[mcp]")', file=sys.stderr)
        return 2
    server.run(transport="stdio")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print("binwitness: interrupted", file=sys.stderr)
        # Lookups already sent hold their worker threads until they answer or time out, and the interpreter
        # waits for them before it exits. The cache is written atomically, so nothing is left half-written.
        if threading.active_count() > 1:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(130)
        return 130


def _output_directory(parser: argparse.ArgumentParser, path: Path):
    """Checked before the scan rather than after it: a large delivery takes many minutes to scan."""
    if path.exists() and not path.is_dir():
        parser.error(f"--out {path} is a file; give a directory for the result files")
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        parser.error(f"cannot create --out {path}: {error}")
    if not os.access(path, os.W_OK):
        parser.error(f"cannot write to --out {path}")


def _main(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(prog="binwitness", description=DESCRIPTION)
    parser.add_argument("--version", action="version", version=f"binwitness {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("scan", help="identify components in delivered artifacts")
    run.add_argument("inputs", nargs="+", type=Path, help="files or directories (archives, images, builds)")
    run.add_argument("-o", "--out", type=Path, required=True, help="output directory")
    run.add_argument("--first-party-group", action="append", default=[], metavar="PREFIX",
                     help="Maven groupId prefix of your own code (repeatable)")
    run.add_argument("--first-party-jar", action="append", default=[], metavar="PREFIX",
                     help="jar file name prefix of your own code (repeatable)")
    run.add_argument("--first-party-npm", action="append", default=[], metavar="PREFIX",
                     help="npm package name prefix of your own code, e.g. @acme/ (repeatable)")
    run.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                     help="skip locations matching this glob (repeatable)")
    run.add_argument("--class-search", action="store_true",
                     help="identify rebuilt jars that carry no coordinates: search Maven Central for one class "
                          "name per unidentified jar and try coordinates its file name suggests, then compare "
                          "contents (sends that class name and those coordinates)")
    run.add_argument("--maven-repo", action="append", default=[], metavar="URL",
                     help="another Maven repository that publishes releases Maven Central does not have "
                          "(milestones, a vendor's own); checked after Central, in the order given (repeatable)")
    run.add_argument("--no-js", action="store_true", help="do not look up vendored JavaScript files")
    run.add_argument("--no-licenses", action="store_true", help="skip license resolution")
    run.add_argument("--no-vulns", action="store_true", help="skip vulnerability lookup")
    run.add_argument("--no-upgrades", action="store_true",
                     help="skip upgrade advice (which published version leaves the findings behind; reads each "
                          "vulnerable package's version list and all of its advisories)")
    run.add_argument("--no-reachability", action="store_true",
                     help="skip reachability (whether the application's classes can call the classes each finding's "
                          "fix changed; parses every class file, and fetches the fix commits the advisories cite from "
                          "GitHub)")
    run.add_argument("--keep-code", action="store_true",
                     help="write analysed application classes, resources and finding-referenced library classes to "
                          "code/ beside binwitness.json, for MCP code tools (requires reachability)")
    run.add_argument("--product", action="append", default=[], metavar="VENDOR:PRODUCT:VERSION",
                     help="what the delivery is, as NVD names it: its CVEs at this version are listed apart from those of "
                          "the components (repeatable; `binwitness products TEXT` finds the name)")
    run.add_argument("--unpacker", help="rar/7z extractor to use (unrar, 7z or bsdtar; default: first on PATH)")
    run.add_argument("--fail-on", choices=[s.lower() for s in SEVERITIES[:4]],
                     help="exit with status 3 if any vulnerability at or above this severity is found, or 4 if "
                          "none is but the scan could not check everything (failed or offline lookups, files "
                          "that could not be read) or found nothing to check; low includes findings whose "
                          "advisories state no severity")
    run.add_argument("--fail-on-ignore-dev", action="store_true",
                     help="--fail-on does not count findings that only development dependencies have (they stay in "
                          "the result); malicious packages always count")
    _network_arguments(run)
    _lookup_arguments(run)

    check = commands.add_parser("crosscheck", help="classify another scanner's findings against a scan result")
    check.add_argument("result", type=Path, help="binwitness.json from a scan")
    check.add_argument("other", help="the other tool's findings: CSV (component,version,vulnerability) "
                                     "or CycloneDX JSON")
    check.add_argument("-o", "--out", type=Path, required=True, help="output JSON file")
    _network_arguments(check)

    retest = commands.add_parser("compare", help="compare two scans: which findings a new delivery fixed, left and brought")
    retest.add_argument("old", type=Path, help="the earlier scan: binwitness.json or its directory")
    retest.add_argument("new", type=Path, help="the later scan: binwitness.json or its directory")
    retest.add_argument("-o", "--out", type=Path, help="also write comparison.json and comparison.csv to this directory")

    judged = commands.add_parser("reviews", help="the reviews an assistant recorded for a scan: a summary, and a table "
                                                 "beside what the scan says")
    judged.add_argument("result", type=Path, help="binwitness.json from a scan, or its directory")
    judged.add_argument("-o", "--out", type=Path, help="also write reviews.csv to this directory")
    judged.add_argument("--root", type=Path, action="append", default=[], metavar="DIR",
                        help="a directory that holds the scanned project, to compare the lines and names of its files that "
                             "reviews cite (repeatable)")
    judged.add_argument("--cache-dir", type=Path, default=None,
                        help=f"response cache, for the advisories that reviews quote (default {default_cache_dir()}, or "
                             f"$BINWITNESS_CACHE); nothing is fetched")
    _db_dir_argument(judged)

    named = commands.add_parser("products", help="find what NVD calls a product, for scan --product: the names in the local nvd "
                                                 "dataset that have a text in them, with how many CVE records each has")
    named.add_argument("text", metavar="TEXT", help="a part of the product's name or of its vendor's, or both as vendor:product")
    named.add_argument("--limit", type=_at_least_one, default=30, help="how many to list, the nearest first (default 30)")
    _db_dir_argument(named)

    database = commands.add_parser("db", help="local copies of public datasets: sync, status, remove")
    actions = database.add_subparsers(dest="action", required=True)
    choices = f"{', '.join(DATASETS)}, or a group ({', '.join(GROUPS)})"
    sync = actions.add_parser("sync", help="install datasets, or update installed ones (incremental where the "
                                           "publisher allows)")
    sync.add_argument("datasets", nargs="*", metavar="DATASET", help=f"{choices}; default: those installed")
    sync.add_argument("--full", action="store_true", help="download again in full instead of updating")
    sync.add_argument("--hashes-every", type=float, default=HASHES_REFRESH_DAYS, metavar="DAYS",
                      help=f"download the 1 GB base of the Maven Central hash index again when it is older than "
                           f"this (default {HASHES_REFRESH_DAYS}); every sync in between applies Central's weekly "
                           f"additions")
    _db_dir_argument(sync)
    status = actions.add_parser("status", help="installed datasets, their age and size")
    status.add_argument("--hashes-every", type=float, default=HASHES_REFRESH_DAYS, metavar="DAYS",
                        help="the value you give db sync, to show when the hash index base will be replaced")
    _db_dir_argument(status)
    remove = actions.add_parser("remove", help="delete installed datasets")
    remove.add_argument("datasets", nargs="+", metavar="DATASET", help=choices)
    _db_dir_argument(remove)

    cache = commands.add_parser("cache", help="licenses and dependencies for a machine without internet access: what an "
                                              "offline scan lacks, looked up on another machine")
    steps = cache.add_subparsers(dest="action", required=True)
    lacking = steps.add_parser("wanted", help="list the public Maven artifacts whose license or published POM an offline scan "
                                              "could not look up; uses no network")
    lacking.add_argument("result", type=Path, help="binwitness.json from a scan, or its directory")
    lacking.add_argument("-o", "--out", type=Path, required=True, help="the list to write, a text file")
    lacking.add_argument("--cache-dir", type=Path, default=None,
                         help=f"response cache; what it answers is not listed (default {default_cache_dir()}, or $BINWITNESS_CACHE)")
    _mirror_argument(lacking)
    _db_dir_argument(lacking)
    fetched = steps.add_parser("fetch", help="look up what such a list names, on a machine with internet access")
    fetched.add_argument("list", type=Path, help="the list that `binwitness cache wanted` wrote")
    fetched.add_argument("-o", "--out", type=Path, required=True,
                         help="directory for the answers: the --cache-dir of the next offline scan")
    _workers_argument(fetched)
    _mirror_argument(fetched)

    serve = commands.add_parser("mcp", help="serve scans and their results to an AI assistant over the Model "
                                            "Context Protocol (stdio); needs the mcp extra",
                                description="Serve scans and their results to an AI assistant over the Model "
                                            "Context Protocol (stdio). --lookup is the most a scan may use; the "
                                            "assistant can ask for less.")
    serve.add_argument("--root", action="append", default=[], type=Path, metavar="DIR",
                       help="a directory whose files the assistant may scan (repeatable); without one it can only "
                            "read results opened by path")
    serve.add_argument("--results", type=Path, default=None, metavar="DIR",
                       help="where scans are written (default: binwitness/scans in the user data directory)")
    serve.add_argument("--allow-class-search", action="store_true",
                       help="let scans use --class-search, which sends class names to Maven Central")
    serve.add_argument("--code-access", choices=("none", "library", "masked", "full"), default="none",
                       help="how much bytecode and configuration the assistant may inspect from a scan's code store: "
                            "none (default, code tools refused), library (kept library classes and local facts), "
                            "masked (+ finding chain application classes and resources, masked; all tool outputs "
                            "scrubbed), full (+ all application classes and resources, raw)")
    serve.add_argument("--maven-repo", action="append", default=[], metavar="URL",
                       help="another Maven repository for every scan (repeatable)")
    _network_arguments(serve)
    _lookup_arguments(serve)

    args = parser.parse_args(argv)
    if args.command == "db":
        return _database(args)
    if args.command == "mcp":
        return _serve(parser, args)
    if args.command == "products":
        return _products(parser, args)
    if args.command == "cache":
        return _wanted(parser, args) if args.action == "wanted" else _fetch(parser, args)
    if args.command == "compare":
        if args.out:
            _output_directory(parser, args.out)
        try:
            compared = comparison.compare_results(comparison.load(args.old), comparison.load(args.new))
        except ValueError as error:
            parser.error(str(error))
        for path in comparison.write(compared, args.out) if args.out else ():
            print(f"wrote {path}", file=sys.stderr)
        print(comparison.render(compared))
        return 0
    if args.command == "reviews":
        try:
            result = comparison.load(args.result)
            directory = args.result if args.result.is_dir() else args.result.parent
            stored = reviews.load_reviews(directory)
        except (ValueError, OSError) as error:
            parser.error(str(error))
        try:
            store = codestore.CodeStore.of_scan(directory, result) if stored else None
        except codestore.StoreError:
            store = None
        compared = basis.compare_all(basis.Seen(
            result=result, store=store, project=evidence.Project(result, [root.resolve() for root in args.root], directory=directory),
            advisories=basis.at_hand(Net(cache_dir=args.cache_dir or default_cache_dir(), offline=True), LocalDb.open(args.db_dir))),
            stored) if stored else []
        if args.out and stored:
            _output_directory(parser, args.out)
            print(f"wrote {reviews.write_csv(result, stored, args.out, compared)}", file=sys.stderr)
        print(reviews.render(result, stored, compared))
        return 0
    if args.command == "scan":
        missing = [str(p) for p in args.inputs if not p.exists()]
        if missing:
            parser.error(f"not found: {', '.join(missing)}")
        if args.fail_on and args.no_vulns:
            parser.error("--fail-on needs the vulnerability lookup that --no-vulns turns off")
        if args.fail_on_ignore_dev and not args.fail_on:
            parser.error("--fail-on-ignore-dev needs --fail-on")
        if args.keep_code and args.no_reachability:
            parser.error("--keep-code needs the reachability analysis that --no-reachability turns off")
        if args.product and args.no_vulns:
            parser.error("--product needs the vulnerability lookup that --no-vulns turns off")
        repositories = _repositories(parser, args.maven_repo)
        if args.product:
            try:
                products.of_the_store(LocalDb.open(args.db_dir), args.product)
            except ValueError as error:
                parser.error(str(error))
        _output_directory(parser, args.out)
        options = Options(first_party_groups=tuple(args.first_party_group),
                          first_party_jars=tuple(args.first_party_jar),
                          first_party_npm=tuple(args.first_party_npm), exclude=tuple(args.exclude),
                          scan_js=not args.no_js, licenses=not args.no_licenses,
                          vulnerabilities=not args.no_vulns, workers=args.workers, unpacker=args.unpacker,
                          class_search=args.class_search, maven_repos=repositories, upgrades=not args.no_upgrades,
                          reachability=not args.no_reachability, keep_code=args.keep_code, products=tuple(args.product),
                          lookup="local" if args.offline and args.lookup == "auto" else args.lookup)
        local = args.offline or args.lookup == "local"
        db = None if args.lookup == "online" else LocalDb.open(args.db_dir)
        # Candidates exist only locally; an online scan takes them from the datasets that are installed.
        result = scan(args.inputs, _net(args, offline=local), options, db=db,
                      candidates_db=LocalDb.open(args.db_dir) if args.lookup == "online" else None,
                      code_dir=args.out / codestore.CODE_DIR_NAME if args.keep_code else None, files_dir=args.out)
        for path in write_all(result, args.out):
            print(f"wrote {path}", file=sys.stderr)
        print(render_summary(result))
        if args.fail_on:
            # A finding without a severity counts at the lowest one that can be given: there is none below it.
            threshold = SEVERITIES.index("UNKNOWN" if args.fail_on == "low" else args.fail_on.upper())
            reached = [v for v in result["vulnerabilities"].values() if SEVERITIES.index(v["severity"]) <= threshold]
            ignored = [v for v in reached if v["dev_only"] and not v["malicious"]] if args.fail_on_ignore_dev else []
            if ignored:
                print(f"binwitness: --fail-on-ignore-dev: {len(ignored)} finding{'' if len(ignored) == 1 else 's'} at "
                      f"that severity {'is' if len(ignored) == 1 else 'are'} only in development dependencies and "
                      f"{'was' if len(ignored) == 1 else 'were'} not counted", file=sys.stderr)
            if len(reached) > len(ignored):
                return 3
            summary = result["summary"]
            unchecked = any(summary["incomplete"].get(k) for k in UNCHECKED)
            # What a war states of itself says nothing of what is to be in it.
            if unchecked or not summary["jars"]["distinct_files"] and all(
                    evidence["method"] == STATED_OF_ITSELF for component in result["components"] for evidence in component["evidence"]):
                print(f"binwitness: --fail-on: nothing {'else ' if ignored else ''}at that severity was found, but "
                      "the scan " + ("could not check everything" if unchecked else "found nothing to check"), file=sys.stderr)
                return 4
            left_out = _not_vouched_for(result)
            if left_out:
                print("binwitness: --fail-on: nothing at that severity was found in what was identified; that leaves out "
                      + ", ".join(left_out), file=sys.stderr)
        return 0

    if args.out.is_dir():
        parser.error(f"--out {args.out} is a directory; give the name of the JSON file to write")
    result = json.loads(args.result.read_text("utf-8"))
    report = crosscheck(result, load_other(args.other), _net(args), workers=min(args.workers, 4))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=1), "utf-8")
    s = report["summary"]
    print(f"components identified at the same version by both: {s['components_in_both']}")
    print(f"findings in both {s['findings_in_both']}, only binwitness {s['only_ours']}, "
          f"only the other tool {s['only_theirs']}")
    among = s["only_theirs_among_candidates"]
    for name, count in s["only_theirs_by_class"].items():
        print(f"  {count:5d}  {name}: {CLASSES[name]}"
              + (f" ({among[name]} of them NVD candidates of this scan)" if among.get(name) else ""))
    if s["only_theirs"] and not s["candidates_checked"]:
        print("  (NVD candidates were not looked for in this scan)")
    if not s["github_token"]:
        print("note: no GitHub token (GITHUB_TOKEN or `gh auth login`); unauthenticated API allows 60 lookups/hour",
              file=sys.stderr)
    return 0
