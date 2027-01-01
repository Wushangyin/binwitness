"""Local datasets: syncing (full, incremental, resumed), OSV range evaluation, and scans that use them."""
import base64
import gzip
import hashlib
import io
import json
import sqlite3
import struct
import tarfile
import threading
import time
import urllib.parse
import zipfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from binwitness import localdb, maven, maven_names, report
from binwitness.cli import main
from binwitness.localdb import Fetcher, LocalDb, SyncError, expand
from binwitness.jar import own_stem
from binwitness.mcp_server import Config, Service
from binwitness.net import Net
from binwitness.output import render_summary
from binwitness.scan import OFFLINE_UNKNOWN, Options, scan
from binwitness.vulns import affects

from helpers import ScriptedTransport, Served, make_jar, make_zip
from test_scan import NETTY_ALL, PUBLISHED, RECORDS, routes


def opener(transport):
    def open_(url, headers):
        status, body, answer = transport("GET", url, None, headers)
        return status, answer, io.BytesIO(body)
    return open_


def fetcher(transport):
    return Fetcher(opener=opener(transport), sleep=lambda s: None)


def advisory(osv_id, name, events=None, modified="2026-01-01T00:00:00Z", ecosystem="Maven", **extra):
    return {"id": osv_id, "modified": modified, "aliases": [], **extra,
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events or [{"introduced": "0"},
                                                                                {"fixed": "2.0"}]}]}]}


def osv_zip(*records):
    return Served(make_zip({f"{r['id']}.json": json.dumps(r) for r in records}))


def changes(*rows):
    return Served("".join(f"{stamp},{record_id}\n" for stamp, record_id in rows).encode())


def never(method, url, body):
    raise AssertionError(f"unexpected request {url}")


# ---- OSV evaluation ------------------------------------------------------------------------------------

def ranged(*events, kind="ECOSYSTEM", ecosystem="Maven", name="g:a", versions=None):
    entry = {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": kind, "events": list(events)}]}
    return {"id": "X", "affected": [entry | ({"versions": versions} if versions else {})]}


@pytest.mark.parametrize("record, version, expected", [
    (ranged({"introduced": "0"}, {"fixed": "2.0"}), "1.9", True),
    (ranged({"introduced": "0"}, {"fixed": "2.0"}), "2.0", False),
    (ranged({"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.5"}), "1.7", False),
    (ranged({"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.5"}), "2.1", True),
    (ranged({"introduced": "1.0"}, {"fixed": "1.5"}), "0.9", False),
    (ranged({"fixed": "2.0"}, {"introduced": "1.0"}), "1.5", True),
    (ranged({"introduced": "2.0"}, {"fixed": "2.5"}, {"introduced": "1.0"}, {"fixed": "1.5"}), "2.1", True),
    (ranged({"introduced": "0"}, {"last_affected": "1.4"}), "1.4", True),
    (ranged({"introduced": "0"}, {"last_affected": "1.4"}), "1.4.1", False),
    # OSV's own service goes by the last of several, wherever no other range begins between them.
    (ranged({"introduced": "0"}, {"last_affected": "3.2.0"}, {"last_affected": "3.4.8"}), "3.4.8", True),
    (ranged({"introduced": "0"}, {"last_affected": "3.4.8"}, {"last_affected": "3.2.0"}), "3.4.9", False),
    (ranged({"introduced": "1.0"}, {"last_affected": "1.5"}, {"introduced": "2.0"}, {"last_affected": "2.5"}), "1.7", False),
    (ranged({"introduced": "1.0"}, {"last_affected": "1.5"}, {"introduced": "2.0"}, {"last_affected": "2.5"}), "2.5", True),
    (ranged({"introduced": "0"}, {"last_affected": "1.5"}, {"last_affected": "2.0"}, {"introduced": "3.0"}, {"fixed": "3.1"}), "1.8", True),
    (ranged({"introduced": "0"}, {"last_affected": "1.5"}, {"last_affected": "2.0"}, {"introduced": "3.0"}, {"fixed": "3.1"}), "2.5", False),
    (ranged({"introduced": "0"}, {"last_affected": "1.5"}, {"last_affected": "2.0"}, {"introduced": "3.0"}, {"fixed": "3.1"}), "3.0", True),
    (ranged({"introduced": "0"}, {"last_affected": "1.5"}, {"fixed": "2.0"}), "1.5", True),
    (ranged({"introduced": "0"}, {"last_affected": "1.5"}, {"last_affected": "3.5"}, {"limit": "3.0"}), "1.5", True),
    (ranged({"introduced": "0"}, {"fixed": "5.0.46"}, {"fixed": "5.4.2"}), "5.0.46", False),
    (ranged({"introduced": "0"}, {"limit": "3.0"}), "2.0", True),
    (ranged({"introduced": "0"}, {"limit": "3.0"}), "3.1", False),
    (ranged({"introduced": "0"}, {"fixed": "2.9.10.1"}), "2.9.10", True),
    (ranged({"introduced": "0"}, kind="GIT"), "1.0", False),
    (ranged({"introduced": "0"}, name="g:other"), "1.0", False),
    (ranged({"introduced": "5.0"}, versions=["1.0", "1.1"]), "1.1", True),
])
def test_affects_follows_osv_evaluation(record, version, expected):
    assert affects(record, "maven", "g:a", version) is expected


def test_affects_semver_prereleases():
    record = ranged({"introduced": "0"}, {"fixed": "1.2.3"}, kind="SEMVER", ecosystem="npm", name="left-pad")
    assert affects(record, "npm", "left-pad", "1.2.3-beta.1")
    assert not affects(record, "npm", "left-pad", "1.2.3")


# ---- syncing -------------------------------------------------------------------------------------------

def test_full_sync_then_incremental_update(tmp_path, monkeypatch):
    monkeypatch.setattr(localdb, "CSV_CHUNK", 40)  # several ranged reads, lines split across them
    old = advisory("GHSA-old", "org.example:lib", modified="2026-01-01T00:00:00.123Z")
    gone = advisory("GHSA-gone", "org.example:lib")
    retracted = advisory("GHSA-retracted", "org.example:lib", withdrawn="2026-01-02T00:00:00Z")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(old, gone, retracted)})
    db = LocalDb(tmp_path / "db")
    assert db.sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None) == {
        "osv-maven": "downloaded 3 records"}
    assert [r["id"] for r in db.osv_records("maven", "org.example:lib")] == ["GHSA-gone", "GHSA-old"]
    assert db.state["osv-maven"]["data_as_of"] == "2026-01-01T00:00:00.123000000"

    fixed_earlier = advisory("GHSA-old", "org.example:lib", [{"introduced": "0"}, {"fixed": "1.0"}],
                             modified="2026-02-01T00:00:00.5Z")
    added = advisory("GHSA-new", "org.example:lib", modified="2026-01-15T00:00:00Z")
    transport = ScriptedTransport({
        "/Maven/modified_id.csv": changes(("2026-02-01T00:00:00.5Z", "GHSA-old"),
                                          ("2026-01-15T00:00:00Z", "GHSA-new"),
                                          ("2026-01-10T00:00:00Z", "GHSA-gone"),
                                          ("2025-12-01T00:00:00Z", "GHSA-ancient")),
        "/Maven/GHSA-old.json": fixed_earlier, "/Maven/GHSA-new.json": added, "/Maven/GHSA-gone.json": None,
        "/Maven/GHSA-ancient.json": never, "/Maven/all.zip": never})
    db = LocalDb(tmp_path / "db")
    assert db.sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None) == {
        "osv-maven": "updated: 2 records changed, 1 removed"}
    assert sorted(r["id"] for r in db.osv_records("maven", "org.example:lib")) == ["GHSA-new", "GHSA-old"]
    assert not affects(db.osv_records("maven", "org.example:lib")[1], "maven", "org.example:lib", "1.5")
    assert db.state["osv-maven"]["data_as_of"] == "2026-02-01T00:00:00.500000000"
    assert db.state["osv-maven"]["records"] == 3  # old, new, retracted (kept, filtered when matching)


def test_records_fetched_again_at_the_copy_time_are_not_reported_as_changes(tmp_path):
    held = advisory("GHSA-held", "g:a", modified="2026-03-01T00:00:00Z")
    db = LocalDb(tmp_path)
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(held)})), log=lambda m: None)
    # The newest entry is the copy's own newest record, fetched again by design.
    same = ScriptedTransport({"/Maven/modified_id.csv": changes(("2026-03-01T00:00:00Z", "GHSA-held"),
                                                                ("2026-02-01T00:00:00Z", "GHSA-older")),
                              "/Maven/GHSA-held.json": held, "/Maven/GHSA-older.json": never})
    assert db.sync(["osv-maven"], fetcher=fetcher(same), log=lambda m: None) == {"osv-maven": "up to date"}
    edited = advisory("GHSA-held", "g:a", [{"introduced": "0"}, {"fixed": "3.0"}], modified="2026-03-02T00:00:00Z")
    one = ScriptedTransport({"/Maven/modified_id.csv": changes(("2026-03-02T00:00:00Z", "GHSA-held"),
                                                               ("2026-03-01T00:00:00Z", "GHSA-held")),
                             "/Maven/GHSA-held.json": edited})
    assert db.sync(["osv-maven"], fetcher=fetcher(one), log=lambda m: None) == {
        "osv-maven": "updated: 1 record changed"}
    assert affects(LocalDb(tmp_path).osv_records("maven", "g:a")[0], "maven", "g:a", "2.5")


def test_many_changes_download_the_archive_again(tmp_path, monkeypatch):
    first = advisory("GHSA-a", "g:a")
    db = LocalDb(tmp_path)
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(first)})), log=lambda m: None)
    monkeypatch.setattr(localdb, "INCREMENTAL_LIMIT", 1)
    transport = ScriptedTransport({"/Maven/modified_id.csv": changes(("2026-03-01T00:00:00Z", "GHSA-b"),
                                                                     ("2026-02-01T00:00:00Z", "GHSA-c")),
                                   "/Maven/all.zip": osv_zip(first, advisory("GHSA-b", "g:a"),
                                                             advisory("GHSA-c", "g:a")),
                                   "/Maven/GHSA-": never})
    assert db.sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None) == {
        "osv-maven": "downloaded 3 records"}


def test_monthly_rebuild_drops_records_deleted_upstream(tmp_path):
    db = LocalDb(tmp_path)
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(advisory("GHSA-a", "g:a"))})),
            log=lambda m: None)
    month_ago = (datetime.now(timezone.utc) - timedelta(days=localdb.REBUILD_DAYS + 1)).isoformat()
    db.state["osv-maven"]["full_download"] = month_ago
    db._write_state()
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(advisory("GHSA-b", "g:a")), "modified_id": never})
    db.sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None)
    assert [r["id"] for r in db.osv_records("maven", "g:a")] == ["GHSA-b"]


def test_failed_sync_keeps_the_installed_copy(tmp_path):
    db = LocalDb(tmp_path)
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(advisory("GHSA-a", "g:a"))})),
            log=lambda m: None)
    before = dict(db.state["osv-maven"])
    broken = ScriptedTransport({"/Maven/modified_id.csv": changes(("2026-03-01T00:00:00Z", "GHSA-b")),
                                "/Maven/GHSA-b.json": (503, b"")})
    outcome = db.sync(["osv-maven"], fetcher=fetcher(broken), log=lambda m: None)
    assert outcome["osv-maven"].startswith("failed")
    assert db.state["osv-maven"] == before
    assert [r["id"] for r in LocalDb(tmp_path).osv_records("maven", "g:a")] == ["GHSA-a"]


LOGIN_PAGE = b"<!DOCTYPE html>\n<html><head><title>Sign in, please</title></head>\n<body>login</body></html>\n"


@pytest.mark.parametrize("bad", [
    {"/Maven/modified_id.csv": Served(LOGIN_PAGE)},
    {"/Maven/modified_id.csv": Served(b"")},
    {"/Maven/modified_id.csv": Served(b'{"error": "busy", "code": 14}\n')},
    {"/Maven/modified_id.csv": changes(("2026-03-01T00:00:00Z", "GHSA-b")), "/Maven/GHSA-b.json": LOGIN_PAGE},
    {"/Maven/modified_id.csv": changes(("2026-03-01T00:00:00Z", "GHSA-b")), "/Maven/GHSA-b.json": {"code": 14}},
    {"/Maven/modified_id.csv": changes(("2026-03-01T00:00:00Z", "GHSA-b")), "/Maven/GHSA-b.json": b"[]"},
], ids=["page", "nothing", "error", "record page", "record error", "record list"])
def test_a_change_list_that_is_a_proxy_s_page_does_not_pass_for_up_to_date(tmp_path, bad):
    db = LocalDb(tmp_path)
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(advisory("GHSA-a", "g:a"))})),
            log=lambda m: None)
    before = dict(db.state["osv-maven"])
    outcome = db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport(bad)), log=lambda m: None)
    assert outcome["osv-maven"].startswith("failed: ") and db.state["osv-maven"] == before


def test_an_archive_without_records_does_not_replace_the_copy(tmp_path):
    db = LocalDb(tmp_path)
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(advisory("GHSA-a", "g:a"))})),
            log=lambda m: None)
    empty = ScriptedTransport({"/Maven/all.zip": Served(make_zip({"README": "moved"}))})
    assert db.sync(["osv-maven"], full=True, fetcher=fetcher(empty), log=lambda m: None)["osv-maven"].startswith("failed: ")
    assert [r["id"] for r in LocalDb(tmp_path).osv_records("maven", "g:a")] == ["GHSA-a"]


@pytest.mark.parametrize("body", [LOGIN_PAGE, b"[]", b'{"code": 14}', b'{"vulnerabilities": []}', b'{"vulnerabilities": 3}'])
def test_a_catalog_that_is_something_else_is_a_failed_sync(tmp_path, body):
    transport = ScriptedTransport({"known_exploited": body, "spring.io": body})
    db = LocalDb(tmp_path)
    outcomes = db.sync(["kev", "spring"], fetcher=fetcher(transport), log=lambda m: None)
    assert all(outcome.startswith("failed: ") for outcome in outcomes.values()) and not db.state


class Dropping(io.BytesIO):
    def read(self, size=-1):
        chunk = super().read(size)
        if not chunk:
            raise ConnectionResetError("connection reset by peer")
        return chunk


def test_download_resumes_after_a_dropped_connection(tmp_path):
    data = bytes(range(256)) * 40
    sent = []

    def open_(url, headers):
        sent.append(dict(headers))
        if len(sent) == 1:
            return 200, {"Content-Length": str(len(data)), "ETag": '"v1"'}, Dropping(data[:1000])
        start = int(headers["Range"][len("bytes="):-1])
        return 206, {"Content-Range": f"bytes {start}-{len(data) - 1}/{len(data)}"}, io.BytesIO(data[start:])

    target = tmp_path / "file"
    seen = []
    Fetcher(opener=open_, sleep=lambda s: None).download("https://x/f", target, sha256=f"sha256:{hashlib.sha256(data).hexdigest()}",
                                                        progress=lambda done, total: seen.append((done, total)))
    assert target.read_bytes() == data
    assert sent[1] == {"Range": "bytes=1000-", "If-Range": '"v1"'}
    # What an attempt begins with is told first: the speed is that of what it fetches.
    assert seen == [(0, len(data)), (1000, len(data)), (1000, len(data)), (len(data), len(data))]


def test_kev_sync(tmp_path):
    catalog = {"dateReleased": "2026-10-28T17:00:00.000Z",
               "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}
    db = LocalDb(tmp_path)
    assert db.sync(["kev"], fetcher=fetcher(ScriptedTransport({"known_exploited": catalog})), log=lambda m: None) == {
        "kev": "downloaded 1 entry"}
    assert db.kev() == {"CVE-2021-44228": "2021-12-10"}
    written = db.path("kev").stat().st_mtime_ns
    assert db.sync(["kev"], fetcher=fetcher(ScriptedTransport({"known_exploited": catalog})), log=lambda m: None) == {
        "kev": "up to date"}
    assert db.path("kev").stat().st_mtime_ns == written
    newer = {"dateReleased": "2026-10-29T17:00:00.000Z",
             "vulnerabilities": [*catalog["vulnerabilities"], {"cveID": "CVE-2026-0001", "dateAdded": "2026-10-29"}]}
    assert db.sync(["kev"], fetcher=fetcher(ScriptedTransport({"known_exploited": newer})), log=lambda m: None) == {
        "kev": "downloaded 2 entries"}
    assert LocalDb(tmp_path).kev()["CVE-2026-0001"] == "2026-10-29"


@pytest.mark.parametrize("answer", [{"error": "try later"}, {"vulnerabilities": []}, {"vulnerabilities": {"a": 1}}, []])
def test_an_answer_that_is_no_catalog_does_not_replace_the_one_held(tmp_path, answer):
    db = LocalDb(tmp_path)
    catalog = {"dateReleased": "2026-10-28T17:00:00.000Z", "vulnerabilities": [{"cveID": "CVE-2021-1", "dateAdded": "2021-12-10"}]}
    db.sync(["kev"], fetcher=fetcher(ScriptedTransport({"known_exploited": catalog})), log=lambda m: None)
    outcome = db.sync(["kev"], fetcher=fetcher(ScriptedTransport({"known_exploited": answer})), log=lambda m: None)
    assert outcome["kev"].startswith("failed: ") and "not a KEV catalog" in outcome["kev"]
    assert LocalDb(tmp_path).kev() == {"CVE-2021-1": "2021-12-10"}


@pytest.mark.parametrize("listed, record, why", [
    (Served(b"<html>sign in</html>"), None, "not a list of changes"), (Served(b"2026-02-01T00:00:00Z"), None, "not a list of changes"),
    (None, [], "not this record"), (None, {"error": "try later"}, "not this record"),
    (None, advisory("GHSA-other", "g:a"), "not this record")])
def test_an_update_that_is_answered_with_something_else_leaves_the_copy_as_it_was(tmp_path, listed, record, why):
    held = advisory("GHSA-held", "g:a")
    LocalDb(tmp_path).sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(held)})), log=lambda m: None)
    before = LocalDb(tmp_path).state["osv-maven"]
    transport = ScriptedTransport({"modified_id.csv": listed or changes(("2026-02-01T00:00:00Z", "GHSA-held")),
                                   "/Maven/GHSA-held.json": record, "/Maven/all.zip": never})
    outcome = LocalDb(tmp_path).sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None)
    assert outcome["osv-maven"].startswith("failed: ") and why in outcome["osv-maven"]
    db = LocalDb(tmp_path)
    assert db.state["osv-maven"] == before and db.osv_records("maven", "g:a") == [held]


def test_concurrent_syncs_keep_each_others_datasets(tmp_path):
    catalog = {"dateReleased": "2026-10-28T17:00:00.000Z", "vulnerabilities": [{"cveID": "CVE-2020-1"}]}
    opened_earlier = LocalDb(tmp_path)
    LocalDb(tmp_path).sync(["kev"], fetcher=fetcher(ScriptedTransport({"known_exploited": catalog})),
                           log=lambda m: None)
    transport = ScriptedTransport({"Maven/all.zip": Served(osv_zip(advisory("GHSA-a", "g:a")))})
    opened_earlier.sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None)
    assert LocalDb(tmp_path).installed() == ["osv-maven", "kev"]


def test_a_second_sync_on_the_same_directory_is_refused(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(localdb, "Fetcher", lambda: Fetcher(opener=lambda url, headers: never("GET", url, None)))
    with LocalDb(tmp_path)._exclusive():
        assert main(["db", "sync", "kev", "--db-dir", str(tmp_path)]) == 1
        assert main(["db", "remove", "kev", "--db-dir", str(tmp_path)]) == 1
    assert "another `binwitness db` command" in capsys.readouterr().err


def test_download_resumes_a_connection_closed_early(tmp_path):
    data = bytes(range(256)) * 40
    slept = []

    def open_(url, headers):
        # Every connection ends cleanly after 1000 bytes, as a dropped one looks to http.client.
        start = int(headers["Range"][len("bytes="):-1]) if "Range" in headers else 0
        piece = io.BytesIO(data[start:start + 1000])
        if start:
            return 206, {"Content-Range": f"bytes {start}-{len(data) - 1}/{len(data)}"}, piece
        return 200, {"Content-Length": str(len(data))}, piece

    target = tmp_path / "file"
    Fetcher(opener=open_, retries=3, sleep=slept.append).download(
        "https://x/f", target, sha256=f"sha256:{hashlib.sha256(data).hexdigest()}")
    assert target.read_bytes() == data
    assert slept == []


class RangeServer:
    """A file served as a CDN serves it: ranges with Content-Range, an ETag, and ``If-Range`` honoured."""

    def __init__(self, data: bytes, ranges: bool = True):
        self.data, self.etag, self.ranges = data, '"v1"', ranges
        self.asked, self.served = [], []  # served: the ranges sent whole
        self.cut = {}  # where a range starts: bytes sent before the connection drops
        self.refused = set()  # ranges answered 503

    def __call__(self, url, headers):
        span = headers.get("Range")
        self.asked.append(span)
        if not (self.ranges and span) or headers.get("If-Range", self.etag) != self.etag:
            return 200, {"Content-Length": str(len(self.data)), "ETag": self.etag}, io.BytesIO(self.data)
        start, _, end = span[len("bytes="):].partition("-")
        if span in self.refused:
            return 503, {}, io.BytesIO(b"")
        start, end = int(start), int(end) if end else len(self.data) - 1
        body = self.data[start:end + 1][:self.cut.pop(start, None)]
        if len(body) == end + 1 - start:
            self.served.append(span)
        return 206, {"Content-Range": f"bytes {start}-{end}/{len(self.data)}", "ETag": self.etag}, io.BytesIO(body)


PARTS = ["bytes=0-1279", "bytes=1280-2559", "bytes=2560-3839", "bytes=3840-5119"]


def test_a_large_download_is_fetched_in_pieces_and_a_dropped_piece_resumes(tmp_path, monkeypatch):
    monkeypatch.setattr(localdb, "PART_SIZE", 1280)
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    server.cut[1280] = 500
    seen, slept = [], []
    target = tmp_path / "file"
    Fetcher(opener=server, sleep=slept.append).download(
        "https://x/f", target, sha256=f"sha256:{hashlib.sha256(data).hexdigest()}",
        progress=lambda done, total: seen.append((done, total)), connections=2)
    assert target.read_bytes() == data
    assert server.asked[0] == "bytes=0-0"
    assert sorted(server.asked[1:]) == sorted([*PARTS, "bytes=1780-2559"])
    assert (max(seen), slept) == ((len(data), len(data)), [])
    assert [p.name for p in tmp_path.iterdir()] == ["file"]


def test_a_piece_that_fails_is_resumed_alone_by_the_next_download(tmp_path, monkeypatch):
    monkeypatch.setattr(localdb, "PART_SIZE", 1280)
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    server.refused.add(PARTS[2])
    target = tmp_path / "file"
    with pytest.raises(SyncError, match="HTTP 503 after 2 attempts"):
        Fetcher(opener=server, retries=2, sleep=lambda s: None).download("https://x/f", target, connections=4)
    assert not target.exists()
    fetched = set(server.served)
    assert PARTS[2] not in fetched
    server.refused.clear()
    server.asked.clear()
    Fetcher(opener=server, sleep=lambda s: None).download("https://x/f", target, connections=4)
    assert target.read_bytes() == data
    assert sorted(server.asked) == sorted(["bytes=0-0", *(p for p in PARTS if p not in fetched)])
    assert [p.name for p in tmp_path.iterdir()] == ["file"]
    # Once a piece has failed, none is started: a server refusing them all is asked for those under way only.
    target.unlink()
    server.refused.update(PARTS)
    server.asked.clear()
    with pytest.raises(SyncError):
        Fetcher(opener=server, retries=2, sleep=lambda s: None).download("https://x/f", target, connections=2)
    assert server.asked[0] == "bytes=0-0" and set(server.asked[1:]) <= set(PARTS[:2])


def test_pieces_of_a_file_that_changed_are_not_joined(tmp_path, monkeypatch):
    monkeypatch.setattr(localdb, "PART_SIZE", 1280)
    data, changed = bytes(range(256)) * 20, bytes(range(255, -1, -1)) * 20
    server = RangeServer(data)
    server.refused.add(PARTS[2])
    target = tmp_path / "file"
    with pytest.raises(SyncError):
        Fetcher(opener=server, retries=1, sleep=lambda s: None).download("https://x/f", target, connections=4)
    # Changed between two syncs: the pieces kept are dropped.
    server.data, server.etag = changed, '"v2"'
    server.refused.clear()
    server.asked.clear()
    Fetcher(opener=server, sleep=lambda s: None).download("https://x/f", target, connections=4)
    assert target.read_bytes() == changed
    assert sorted(server.asked) == sorted(["bytes=0-0", *PARTS])
    # Changed during the download: the pieces asked by the old ETag come whole; it is fetched again, in one.
    target.unlink()
    server.asked.clear()

    def changing(url, headers):
        answer = server(url, headers)
        if headers.get("Range") == "bytes=0-0":
            server.data, server.etag = data, '"v3"'
        return answer
    Fetcher(opener=changing, sleep=lambda s: None).download("https://x/f", target, connections=2)
    assert target.read_bytes() == data
    assert (server.asked[0], server.asked[-1]) == ("bytes=0-0", None) and set(server.asked[1:-1]) <= set(PARTS)
    # Beside the file, what the server called it: a later download tells by it whether the file is still that.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["file", "file.validator"]


class Held:
    """A connection that sends its body in steps: so many bytes, then nothing until the step's event is set (or
    its function returns)."""

    def __init__(self, body: bytes, *steps):
        self.body, self.steps, self.at = body, list(steps), 0
        self.closed = threading.Event()

    def read(self, size=-1):
        while self.steps and self.at >= self.steps[0][0]:
            wait = self.steps.pop(0)[1]
            wait.wait(10) if isinstance(wait, threading.Event) else wait()
        end = min(self.steps[0][0] if self.steps else len(self.body), len(self.body),
                  len(self.body) if size < 0 else self.at + size)
        chunk, self.at = self.body[self.at:end], max(self.at, end)
        return chunk

    def close(self):
        self.closed.set()


def holding(server, held: dict):
    """``server``, with the ranges ``held`` maps to steps answered by a Held connection."""
    streams = {}

    def open_(url, headers):
        status, answer, stream = server(url, headers)
        if headers.get("Range") in held:
            streams[headers["Range"]] = Held(stream.read(), *held[headers["Range"]])
            return status, answer, streams[headers["Range"]]
        return status, answer, stream
    return open_, streams


@pytest.fixture
def quick_seconds(monkeypatch):
    """Pieces of 1280 bytes; a piece is fetched a second time once it has run 50 ms slower than the others (by
    then a held connection has sent what it sends: one with nothing yet would be asked again from the start)."""
    monkeypatch.setattr(localdb, "PART_SIZE", 1280)
    monkeypatch.setattr(localdb, "HEDGE_LEAST", 0.05)
    monkeypatch.setattr(localdb, "HEDGE_AFTER", 0.05)
    monkeypatch.setattr(localdb, "HEDGE_CHECK", 0.01)


def test_a_piece_held_up_at_the_end_is_fetched_again_and_taken_from_the_first_to_finish(tmp_path, quick_seconds):
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    release, moved = threading.Event(), threading.Event()
    piece = tmp_path / "file.4-of-4"

    def own_fetch_moves_on():
        moved.set()
        deadline = time.monotonic() + 10
        while piece.stat().st_size < 400 and time.monotonic() < deadline:
            time.sleep(0.005)
    # Its own fetch sends 100 bytes; the second fetch begins from there, and the own one sends 300 more before
    # the second sends anything.
    open_, streams = holding(server, {PARTS[3]: [(100, moved), (400, release)],
                                      "bytes=3940-5119": [(0, own_fetch_moves_on)]})
    target = tmp_path / "file"
    Fetcher(opener=open_, sleep=lambda s: None).download(
        "https://x/f", target, sha256=f"sha256:{hashlib.sha256(data).hexdigest()}", connections=2)
    assert target.read_bytes() == data
    # The rest is asked once more, after every piece has been started.
    assert sorted(server.asked[1:-1]) == PARTS and server.asked[-1] == "bytes=3940-5119"
    # The fetch that lost goes on until its connection sends again, and then writes nothing.
    release.set()
    assert streams[PARTS[3]].closed.wait(5)
    assert target.read_bytes() == data
    assert [p.name for p in tmp_path.iterdir()] == ["file"]


@pytest.mark.parametrize("held, sent, again, most", [
    # Each rest is less than half a piece: both are fetched again at once.
    ((2, 3), 700, 2, 2),
    # Either rest is most of a piece: the one is fetched again only once the other's second fetch is over.
    ((2, 3), 100, 2, 1),
    # More connections are idle, and the rest is small: a piece is fetched a second time over one of them.
    ((3,), 1000, 1, 1),
])
def test_pieces_are_fetched_again_at_once_as_far_as_their_rests_keep_within_a_piece(
        tmp_path, quick_seconds, held, sent, again, most):
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    release, gate = threading.Event(), threading.Event()
    open_, _ = holding(server, {PARTS[k]: [(sent, release)] for k in held})
    seconds, open_at_once = [], [0]

    def opener(url, headers):
        status, answer, stream = open_(url, headers)
        if headers["Range"] in ("bytes=0-0", *PARTS):
            return status, answer, stream
        # The first second fetch is held a while: one started meanwhile would be open with it.
        if not seconds:
            threading.Timer(0.3, gate.set).start()
        seconds.append(Held(stream.read(), (0, gate)))
        open_at_once[0] = max(open_at_once[0], sum(not s.closed.is_set() for s in seconds))
        return status, answer, seconds[-1]
    try:
        Fetcher(opener=opener, sleep=lambda s: None).download("https://x/f", tmp_path / "file", connections=4)
    finally:
        release.set()
    assert (tmp_path / "file").read_bytes() == data
    # No own fetch got further meanwhile: nothing was fetched twice.
    assert (len(seconds), open_at_once[0]) == (again, most)


class ClosedLate:
    """A connection taken down slowly: its fetch ends a while after the piece is complete."""

    def __init__(self, stream):
        self.stream = stream

    def read(self, size=-1):
        return self.stream.read(size)

    def close(self):
        time.sleep(0.1)
        self.stream.close()


def test_a_second_fetchs_file_is_not_deleted_twice_at_once(tmp_path, quick_seconds, monkeypatch):
    # Windows refuses to delete a file while another deletion of it is under way (WinError 5).
    data = bytes(range(256)) * 20
    release = threading.Event()
    open_, _ = holding(RangeServer(data), {PARTS[3]: [(100, release)]})
    asked_again = []

    def opener(url, headers):
        status, answer, stream = open_(url, headers)
        if headers["Range"] in ("bytes=0-0", *PARTS):
            return status, answer, stream
        asked_again.append(headers["Range"])
        return status, answer, ClosedLate(stream)
    deleting, refused, lock, unlink = set(), [], threading.Lock(), Path.unlink

    def slow_unlink(path, missing_ok=False):
        if not path.name.endswith(".second") or not path.exists():
            return unlink(path, missing_ok=missing_ok)
        with lock:
            if path in deleting:
                refused.append(path.name)
                raise PermissionError(13, "Access is denied", str(path))
            deleting.add(path)
        try:
            time.sleep(0.2)  # the deletion under way, during which no other may begin
            return unlink(path, missing_ok=missing_ok)
        finally:
            with lock:
                deleting.discard(path)
    monkeypatch.setattr(Path, "unlink", slow_unlink)
    try:
        Fetcher(opener=opener, sleep=lambda s: None).download("https://x/f", tmp_path / "file", connections=2)
    finally:
        release.set()
    assert (tmp_path / "file").read_bytes() == data
    assert len(asked_again) == 1 and refused == []
    assert [p.name for p in tmp_path.iterdir()] == ["file"]


def test_a_second_fetchs_file_that_cannot_be_deleted_is_left_to_the_next_download(tmp_path, quick_seconds,
                                                                                   monkeypatch):
    # As one a virus scanner holds open on Windows: nothing reads it, and the next download of the file removes it.
    data = bytes(range(256)) * 20
    release = threading.Event()
    open_, _ = holding(RangeServer(data), {PARTS[3]: [(100, release)]})
    held, unlink = [True], Path.unlink

    def refuse(path, missing_ok=False):
        if held[0] and path.name.endswith(".second") and path.exists():
            raise PermissionError(13, "Access is denied", str(path))
        return unlink(path, missing_ok=missing_ok)
    monkeypatch.setattr(Path, "unlink", refuse)
    target, digest = tmp_path / "file", f"sha256:{hashlib.sha256(data).hexdigest()}"
    try:
        Fetcher(opener=open_, sleep=lambda s: None).download("https://x/f", target, sha256=digest, connections=2)
    finally:
        release.set()
    assert target.read_bytes() == data
    assert sorted(p.name for p in tmp_path.iterdir()) == ["file", "file.4-of-4.second"]
    held[0] = False
    target.unlink()
    Fetcher(opener=RangeServer(data), sleep=lambda s: None).download("https://x/f", target, sha256=digest,
                                                                    connections=2)
    assert target.read_bytes() == data
    assert [p.name for p in tmp_path.iterdir()] == ["file"]


def test_bytes_a_second_fetch_got_before_it_failed_count_as_fetched_for_nothing(tmp_path, quick_seconds):
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    release = threading.Event()
    open_, _ = holding(server, {PARTS[2]: [(100, release)], PARTS[3]: [(100, release)]})
    seconds = []

    def opener(url, headers):
        status, answer, stream = open_(url, headers)
        if headers["Range"] in ("bytes=0-0", *PARTS):
            return status, answer, stream
        # Closed after 200 bytes: 200 and either rest of 1180 make more than a piece.
        seconds.append(Held(stream.read()[:200]))
        return status, answer, seconds[-1]

    def let_go_once_another_would_have_started():
        deadline = time.monotonic() + 10
        while not seconds and time.monotonic() < deadline:
            time.sleep(0.005)
        if seconds:
            seconds[0].closed.wait(10)
        # Another second fetch, were it allowed, would start within HEDGE_CHECK of the first one's end.
        time.sleep(0.3)
        release.set()
    threading.Thread(target=let_go_once_another_would_have_started, daemon=True).start()
    Fetcher(opener=opener, sleep=lambda s: None).download("https://x/f", tmp_path / "file", connections=4)
    assert (tmp_path / "file").read_bytes() == data
    assert len(seconds) == 1


def test_a_piece_is_fetched_again_once_it_has_run_as_long_as_one_takes_at_the_others_speed(tmp_path, quick_seconds,
                                                                                         monkeypatch):
    monkeypatch.setattr(localdb, "HEDGE_AFTER", 30.0)
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    release = threading.Event()
    open_, _ = holding(server, {PARTS[3]: [(100, release)]})
    seconds = []

    def opener(url, headers):
        status, answer, stream = open_(url, headers)
        if headers["Range"] not in ("bytes=0-0", *PARTS):
            seconds.append(headers["Range"])
        return status, answer, stream
    # The other pieces took no time: the held one is fetched again after HEDGE_LEAST, long before this.
    threading.Timer(2.0, release.set).start()
    try:
        Fetcher(opener=opener, sleep=lambda s: None).download("https://x/f", tmp_path / "file", connections=4)
    finally:
        release.set()
    assert (tmp_path / "file").read_bytes() == data
    assert seconds == ["bytes=3940-5119"]


def test_second_fetches_fetch_no_more_than_a_piece_twice_in_all(tmp_path, quick_seconds):
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    release, moved = threading.Event(), {2: threading.Event(), 3: threading.Event()}
    seconds, asked = [], []

    def opener(url, headers):
        status, answer, stream = server(url, headers)
        span = headers["Range"]
        if span in PARTS[2:]:
            return status, answer, Held(stream.read(), (100, moved[PARTS.index(span)]), (1000, release))
        if span in ("bytes=0-0", *PARTS):
            return status, answer, stream
        k = int(span[len("bytes="):].split("-")[0]) // 1280

        def own_fetch_gets_900_more():
            moved[k].set()
            deadline = time.monotonic() + 10
            while (tmp_path / f"file.{k + 1}-of-4").stat().st_size < 1000 and time.monotonic() < deadline:
                time.sleep(0.005)
        asked.append(span)
        seconds.append(Held(stream.read(), (0, own_fetch_gets_900_more)))
        return status, answer, seconds[-1]

    def let_go_once_another_would_have_started():
        deadline = time.monotonic() + 10
        while not seconds and time.monotonic() < deadline:
            time.sleep(0.005)
        if seconds:
            seconds[0].closed.wait(10)
        # A second fetch for the other piece, were it allowed, would start within HEDGE_CHECK of the first one's end.
        time.sleep(0.3)
        for event in (*moved.values(), release):
            event.set()
    threading.Thread(target=let_go_once_another_would_have_started, daemon=True).start()
    Fetcher(opener=opener, sleep=lambda s: None).download("https://x/f", tmp_path / "file", connections=4)
    assert (tmp_path / "file").read_bytes() == data
    # 900 bytes of the first were fetched twice: the other's 1180 left would make more than a piece. Once let go,
    # the other may be fetched again for what it has left by then (280 bytes), which keeps within a piece.
    lengths = [int(end) - int(start) + 1 for start, end in (span[len("bytes="):].split("-") for span in asked)]
    assert lengths[0] == 1180 and all(900 + length <= 1280 for length in lengths[1:])


def test_a_sync_stopped_during_a_second_fetch_resumes_the_piece_from_its_own_file(tmp_path, quick_seconds):
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    release = threading.Event()
    open_, streams = holding(server, {PARTS[3]: [(100, release)], "bytes=3940-5119": [(300, release)]})
    target = tmp_path / "file"

    def interrupt(done, total):
        # Ctrl-C once the second fetch has got further than the piece's own.
        if done >= 3 * 1280 + 400:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        Fetcher(opener=open_, sleep=lambda s: None).download("https://x/f", target, progress=interrupt,
                                                             connections=2)
    # What the second fetch had is not kept, even while its connection is still open.
    assert not (tmp_path / "file.4-of-4.second").exists()
    release.set()
    assert len(streams) == 2 and all(s.closed.wait(5) for s in streams.values())
    # Neither wrote after the interrupt, and the second's bytes are not kept.
    assert sorted(p.name for p in tmp_path.iterdir()) == [*(f"file.{k}-of-4" for k in range(1, 5)), "file.parts"]
    assert (tmp_path / "file.4-of-4").read_bytes() == data[3840:3940]
    server.asked.clear()
    Fetcher(opener=server, sleep=lambda s: None).download(
        "https://x/f", target, sha256=f"sha256:{hashlib.sha256(data).hexdigest()}", connections=2)
    assert target.read_bytes() == data
    assert server.asked == ["bytes=0-0", "bytes=3940-5119"]
    assert [p.name for p in tmp_path.iterdir()] == ["file"]


def test_a_second_fetch_left_by_a_sync_killed_outright_is_not_added_to(tmp_path, quick_seconds):
    data = bytes(range(256)) * 20
    server = RangeServer(data)
    # As a sync killed outright leaves it: piece 4 begun, the others not, and a second fetch of piece 4 begun.
    (tmp_path / "file.parts").write_text(json.dumps({"total": 5120, "etag": '"v1"', "piece": 1280}), "utf-8")
    (tmp_path / "file.4-of-4").write_bytes(data[3840:3940])
    (tmp_path / "file.4-of-4.second").write_bytes(b"x" * 300)
    release = threading.Event()

    def open_(url, headers):
        status, answer, stream = server(url, headers)
        # Piece 4's own fetch (the first to ask for the rest of it) sends nothing; its second fetch finishes it.
        if headers["Range"] == "bytes=3940-5119" and server.asked.count("bytes=3940-5119") == 1:
            return status, answer, Held(stream.read(), (0, release))
        return status, answer, stream
    try:
        Fetcher(opener=open_, sleep=lambda s: None).download(
            "https://x/f", tmp_path / "file", sha256=f"sha256:{hashlib.sha256(data).hexdigest()}", connections=2)
    finally:
        release.set()
    assert (tmp_path / "file").read_bytes() == data
    assert sorted(server.asked) == sorted(["bytes=0-0", *PARTS[:3], "bytes=3940-5119", "bytes=3940-5119"])
    assert [p.name for p in tmp_path.iterdir()] == ["file"]


@pytest.mark.parametrize("ranges, size", [(False, 5120), (True, 1280)])
def test_a_file_is_fetched_in_one_when_the_server_sends_no_ranges_or_it_is_small(tmp_path, monkeypatch, ranges, size):
    monkeypatch.setattr(localdb, "PART_SIZE", 1280)
    data = bytes(range(256)) * 20
    server = RangeServer(data[:size], ranges)
    target = tmp_path / "file"
    Fetcher(opener=server, sleep=lambda s: None).download("https://x/f", target, connections=4)
    assert target.read_bytes() == data[:size]
    assert server.asked == ["bytes=0-0", None]


def java_db_layer(tmp_path, rows):
    path = tmp_path / "trivy-java.db"
    path.unlink(missing_ok=True)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript(
            "CREATE TABLE artifacts(id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT);"
            "CREATE TABLE indices(artifact_id INTEGER, version TEXT, sha1 BLOB, archive_type TEXT,"
            " foreign key (artifact_id) references artifacts(id));"
            "CREATE UNIQUE INDEX indices_sha1_idx ON indices(sha1);")
        for number, (group, artifact, version, sha1) in enumerate(rows, 1):
            connection.execute("INSERT INTO artifacts VALUES (?, ?, ?)", (number, group, artifact))
            connection.execute("INSERT INTO indices VALUES (?, ?, ?, 'jar')", (number, version, bytes.fromhex(sha1)))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        archive.add(path, arcname="trivy-java.db")
    return buffer.getvalue()


BASE = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=20)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def ghcr_routes(layer, digest=None, created=BASE, chunks=None):
    digest = digest or f"sha256:{hashlib.sha256(layer).hexdigest()}"
    manifest = {"schemaVersion": 2, "annotations": {"org.opencontainers.image.created": iso(created)},
                "layers": [{"mediaType": localdb.JAVA_DB_LAYER, "digest": digest, "size": len(layer)}]}
    return {"ghcr.io/token": {"token": "anonymous"}, "/manifests/1": manifest, "/blobs/sha256:": Served(layer),
            **central_routes(chunks or {1: index_chunk(created - timedelta(days=30))})}


def index_chunk(cut, *records):
    """A chunk of the Central index in the Maven Indexer format."""
    out = io.BytesIO()
    out.write(struct.pack(">bq", 1, int(cut.timestamp() * 1000)))
    for fields in records:
        out.write(struct.pack(">i", len(fields)))
        for name, value in fields.items():
            name, value = name.encode(), value.encode()
            out.write(struct.pack(">bH", 0, len(name)) + name + struct.pack(">i", len(value)) + value)
    return gzip.compress(out.getvalue())


def published(group, artifact, version, sha1, classifier="NA", extension="jar", in_u=True):
    u = f"{group}|{artifact}|{version}|{classifier}" + (f"|{extension}" if in_u else "")
    return {"u": u, "i": f"jar|1791860776000|1000|0|0|0|{extension}", "m": "1791860776000", "1": sha1}


def checked_long_ago(db):
    """As if Central's index was last looked at eight days ago."""
    state = json.loads((db.directory / "state.json").read_text())
    state["maven-hashes"]["checked"] = iso(datetime.now(timezone.utc) - timedelta(days=8))
    (db.directory / "state.json").write_text(json.dumps(state))


class Limited(Served):
    """A chunk that can be dated, but whose download the server refuses for a day."""

    refused = 0

    def respond(self, headers):
        if headers.get("Range") == "bytes=0-4095":
            return super().respond(headers)
        type(self).refused += 1
        return 429, b"", {"Retry-After": "86400"}


class HeadOnly(Served):
    """A chunk that may only be dated from its first bytes, never downloaded."""

    def respond(self, headers):
        assert headers.get("Range") == "bytes=0-4095", "an old chunk was downloaded"
        return super().respond(headers)


def central_routes(chunks, chain="7", listed=None):
    numbers = sorted(listed or chunks, reverse=True)
    properties = (f"#Thu Oct 22 16:29:55 UTC 2026\nnexus.index.chain-id={chain}\n"
                  f"nexus.index.last-incremental={numbers[0]}\n"
                  + "".join(f"nexus.index.incremental-{i}={n}\n" for i, n in enumerate(numbers)))
    return {"nexus-maven-repository-index.properties": properties.encode(),
            **{f"nexus-maven-repository-index.{n}.gz": c if isinstance(c, Served) else Served(c)
               for n, c in chunks.items()}}


@pytest.mark.parametrize("page", [LOGIN_PAGE, b"", b"nexus.index.chain-id=7\n"])
def test_an_index_listing_that_is_something_else_does_not_pass_for_no_additions(tmp_path, page):
    sha1 = hashlib.sha1(PUBLISHED).hexdigest()
    layer = java_db_layer(tmp_path, [("org.example", "lib", "1.0", sha1)])
    transport = ScriptedTransport({**ghcr_routes(layer), "nexus-maven-repository-index.properties": Served(page)})
    outcome = LocalDb(tmp_path / "db").sync(["maven-hashes"], fetcher=fetcher(transport), log=lambda m: None)
    assert outcome["maven-hashes"].startswith("failed: ")


def test_maven_hashes_sync_skips_an_unchanged_release(tmp_path):
    sha1 = hashlib.sha1(PUBLISHED).hexdigest()
    layer = java_db_layer(tmp_path, [("org.example", "lib", "1.0", sha1)])
    db = LocalDb(tmp_path / "db")
    assert db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer))), log=lambda m: None) == {
        "maven-hashes": "downloaded 1 jar hashes; no new additions on Central"}
    assert db.coordinates_for_sha1(sha1) == [("org.example", "lib", "1.0")]
    assert db.state["maven-hashes"]["data_as_of"] == iso(BASE)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    kept = db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({"": never})), log=lambda m: None)
    assert kept["maven-hashes"] == f"base of {iso(BASE)[:10]} kept (downloaded again after 180 days); " \
                                   f"Central's additions checked on {today} (again after 7 days)"
    again = ScriptedTransport({**ghcr_routes(layer), "/blobs/": never, ".index/": never})
    assert db.sync(["maven-hashes"], hashes_every=0, fetcher=fetcher(again), log=lambda m: None) == {
        "maven-hashes": f"up to date; Central's additions checked on {today} (again after 7 days)"}
    checked_long_ago(db)
    assert db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**ghcr_routes(layer), "ghcr.io": never})),
                   log=lambda m: None)["maven-hashes"].endswith("; no new additions on Central")


def test_maven_hashes_download_asks_for_a_new_token_when_resuming(tmp_path):
    sha1 = "11" * 20
    layer = java_db_layer(tmp_path, [("g", "a", "1", sha1)])
    scripted = opener(ScriptedTransport(ghcr_routes(layer)))
    issued, spent = [], set()

    def open_(url, headers):
        if "ghcr.io/token" in url:
            issued.append(f"t{len(issued)}")
            return 200, {}, io.BytesIO(json.dumps({"token": issued[-1]}).encode())
        if "/blobs/" not in url:
            return scripted(url, headers)
        token = headers["Authorization"]
        if token in spent:
            return 401, {}, io.BytesIO(b"")
        spent.add(token)
        start = int(headers["Range"][len("bytes="):].partition("-")[0]) if "Range" in headers else 0
        piece = io.BytesIO(layer[start:start + len(layer) // 3 + 1])
        if start:
            return 206, {"Content-Range": f"bytes {start}-{len(layer) - 1}/{len(layer)}"}, piece
        return 200, {"Content-Length": str(len(layer))}, piece

    db = LocalDb(tmp_path / "db")
    assert db.sync(["maven-hashes"], fetcher=Fetcher(opener=open_, sleep=lambda s: None), log=lambda m: None) == {
        "maven-hashes": "downloaded 1 jar hashes; no new additions on Central"}
    assert db.coordinates_for_sha1(sha1) == [("g", "a", "1")]


def test_maven_hashes_rejects_a_corrupted_download(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "a", "1", "00" * 20)])
    db = LocalDb(tmp_path / "db")
    outcome = db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer, "sha256:" + "0" * 64))),
                      log=lambda m: None)
    assert "does not match" in outcome["maven-hashes"]
    assert not db.has("maven-hashes")


def test_central_additions_extend_the_base(tmp_path):
    base_jar, early, late, native, newest = ("1" * 40, "2" * 40, "3" * 40, "4" * 40, "5" * 40)
    layer = java_db_layer(tmp_path, [("g", "base", "1", base_jar), ("g", "native", "1", "7" * 40),
                                     ("g", "native", "1", "8" * 40)])
    chunks = {
        10: HeadOnly(index_chunk(BASE - timedelta(days=9), published("g", "older", "1", "9" * 40))),
        # Cut before the base, but within the week it may have missed.
        11: index_chunk(BASE - timedelta(days=3), published("g", "early", "1", early),
                        published("g", "base", "1", base_jar)),
        12: index_chunk(BASE + timedelta(days=4), published("g", "late", "2", native, classifier="linux-x86_64"),
                        published("g", "late", "2", late, in_u=False),
                        published("g", "late", "2", "6" * 40, extension="pom"),
                        published("g", "late", "2", "a" * 40, classifier="sources"),
                        {"del": "g|gone|1|NA|jar"}),
    }
    db = LocalDb(tmp_path / "db")
    transport = ScriptedTransport(ghcr_routes(layer, chunks=chunks))
    assert db.sync(["maven-hashes"], fetcher=fetcher(transport), log=lambda m: None) == {
        "maven-hashes": "downloaded 3 jar hashes; applied Central's additions #11-#12"}
    assert db.coordinates_for_sha1(early) == [("g", "early", "1")]
    assert db.coordinates_for_sha1(base_jar) == [("g", "base", "1")]
    assert db.coordinates_for_sha1(native) == [("g", "late", "2")]
    assert db.coordinates_for_sha1(late) == [("g", "late", "2")]
    assert [db.coordinates_for_sha1(x * 40) for x in "96a"] == [[], [], []]
    assert [db.maven_groups(a) for a in ("base", "early", "nothing")] == [["g"], ["g"], []]
    assert LocalDb(tmp_path / "none").maven_groups("base") == []
    # In the base, in the additions, in neither.
    assert [db.maven_released("g", v) for v in ("1", "2", "3")] == [True, True, False] and not db.maven_released("h", "1")
    entry = db.state["maven-hashes"]
    assert (entry["chunk"], entry["chain"], entry["data_as_of"]) == (12, "7", iso(BASE + timedelta(days=4)))
    assert (entry["base_records"], entry["recent_records"], entry["records"]) == (3, 4, 7)

    chunks[13] = index_chunk(BASE + timedelta(days=11), published("g", "newest", "3", newest))
    checked_long_ago(db)
    later = ScriptedTransport({**central_routes({13: chunks[13]}, listed=[13, 12, 11, 10]), "": never})
    assert LocalDb(tmp_path / "db").sync(["maven-hashes"], fetcher=fetcher(later), log=lambda m: None) == {
        "maven-hashes": f"base of {iso(BASE)[:10]} kept (downloaded again after 180 days); "
                        "applied Central's additions #13-#13"}
    reopened = LocalDb.open(tmp_path / "db")
    assert reopened.coordinates_for_sha1(newest) == [("g", "newest", "3")]
    assert reopened.state["maven-hashes"]["records"] == 8
    checked_long_ago(reopened)
    quiet = ScriptedTransport({**central_routes({}, listed=[13, 12]), "": never})
    assert reopened.sync(["maven-hashes"], fetcher=fetcher(quiet), log=lambda m: None)["maven-hashes"].endswith(
        "no new additions on Central")
    assert next(s for s in reopened.status() if s["name"] == "maven-hashes")["bytes"] > (tmp_path / "db" / "maven-hashes.db").stat().st_size


def _searches(db) -> list:
    return [[db.maven_groups(a) for a in ("base", "both", "late", "nothing")],
            [db.maven_versions(g, a) for g, a in (("g", "both"), ("h", "both"), ("g", "late"), ("x", "late"))],
            [db.maven_released(g, v) for g, v in (("g", "1"), ("g", "9"), ("h", "3"), ("h", "1"))],
            sorted(db.maven_artifacts()), [db.coordinates_for_sha1(digit * 40) for digit in "123456789"]]


def test_a_copy_without_the_indexes_on_names_is_searched_all_the_same_and_gets_them_at_the_next_sync(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40), ("g", "both", "1", "2" * 40)])
    chunks = {5: HeadOnly(index_chunk(BASE - timedelta(days=20))),
              6: index_chunk(BASE + timedelta(days=2), published("g", "both", "9", "3" * 40), published("g", "both", "10", "4" * 40),
                             published("h", "both", "3", "5" * 40), published("g", "both", "1", "2" * 40),
                             published("g", "late", "2", "6" * 40), published("g", "both", "2", "7" * 40))}
    db = LocalDb(tmp_path / "db")
    db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer, chunks=chunks))), log=lambda m: None)
    expected = _searches(db)
    # As the file has them: a version is not sorted here, and one is said once.
    assert expected[1] == [["1", "9", "10", "2"], ["3"], ["2"], []]
    assert expected[0] == [["g"], ["g", "h"], ["g"], []] and expected[2] == [True, True, True, False]
    assert db._unindexed is None    # it has the indexes: no copy with some is made in memory
    db.close()

    recent = tmp_path / "db/maven-hashes-recent.sqlite"

    def indexes() -> set[str]:
        with closing(sqlite3.connect(recent)) as file:
            return {name for (name,) in file.execute("SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")}
    whole = indexes()
    assert {"hashes_artifact", "hashes_release"} <= whole
    with closing(sqlite3.connect(recent)) as file:
        file.execute("DROP INDEX hashes_artifact")
        file.execute("DROP INDEX hashes_release")
        file.commit()
    before = recent.read_bytes()
    old = LocalDb.open(tmp_path / "db")
    for _ in range(localdb.SEARCHES_UNINDEXED):
        assert _searches(old) == expected
    assert old._unindexed is None
    old.close()
    assert recent.read_bytes() == before and not {"hashes_artifact", "hashes_release"} & indexes()

    # Nothing new on Central: they are made all the same.
    checked_long_ago(old)
    quiet = ScriptedTransport({**central_routes({}, listed=[6, 5]), "": never})
    synced = LocalDb(tmp_path / "db")
    assert synced.sync(["maven-hashes"], fetcher=fetcher(quiet), log=lambda m: None)["maven-hashes"].endswith("no new additions on Central")
    assert indexes() == whole and _searches(synced) == expected


def test_a_copy_without_the_file_of_the_additions_says_so_and_gets_them_again(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)])
    chunks = {5: HeadOnly(index_chunk(BASE - timedelta(days=20))),
              6: index_chunk(BASE + timedelta(days=2), published("g", "new", "1", "2" * 40))}
    LocalDb(tmp_path / "db").sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer, chunks=chunks))),
                                  log=lambda m: None)
    whole = LocalDb.open(tmp_path / "db")
    assert whole.coordinates_for_sha1("2" * 40) and whole.stale() == []
    assert whole.provenance()["maven-hashes"]["data_as_of"] == whole.data_as_of("maven-hashes") == iso(BASE + timedelta(days=2))
    whole.close()
    # Copied to another machine by the names of its datasets.
    (tmp_path / "db/maven-hashes-recent.sqlite").unlink()
    db = LocalDb.open(tmp_path / "db")
    assert db.stale() == [] and db.coordinates_for_sha1("2" * 40) == []
    assert db.provenance()["maven-hashes"]["data_as_of"] == db.data_as_of("maven-hashes") == iso(BASE)
    [said] = db.stale()
    assert "maven-hashes-recent.sqlite" in said and iso(BASE)[:10] in said and "db sync maven-hashes" in said
    row = next(s for s in db.status() if s["name"] == "maven-hashes")
    assert (row["data_as_of"], row["records"], row["chunk"]) == (iso(BASE), 1, None)
    # Even though Central was looked at today.
    outcome = db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**central_routes(chunks), "ghcr.io": never})),
                      log=lambda m: None)
    assert outcome["maven-hashes"].endswith("applied Central's additions #6-#6")
    assert db.coordinates_for_sha1("2" * 40) == [("g", "new", "1")] and db.stale() == []
    assert db.state["maven-hashes"]["data_as_of"] == iso(BASE + timedelta(days=2))


def test_copy_installed_before_additions_existed_catches_up(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)])
    db = LocalDb(tmp_path / "db")
    db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer))), log=lambda m: None)
    entry = db.state["maven-hashes"]
    db.state["maven-hashes"] = {"digest": entry["digest"], "data_as_of": entry["data_as_of"], "records": 1,
                                "downloaded": entry["synced"], "synced": entry["synced"]}
    db._write_state()
    chunks = {5: HeadOnly(index_chunk(BASE - timedelta(days=20))),
              6: index_chunk(BASE + timedelta(days=2), published("g", "new", "1", "2" * 40))}
    outcome = db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**central_routes(chunks), "ghcr.io": never})),
                      log=lambda m: None)
    assert outcome["maven-hashes"].endswith("applied Central's additions #6-#6")
    assert db.coordinates_for_sha1("2" * 40) == [("g", "new", "1")]
    assert (db.state["maven-hashes"]["base_records"], db.state["maven-hashes"]["records"]) == (1, 2)


@pytest.mark.parametrize("change", ["restarted", "gap", "truncated", "base too old", "no longer served"])
def test_additions_that_cannot_be_applied_leave_the_copy_as_it_was(tmp_path, change):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)])
    first = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
             3: index_chunk(BASE + timedelta(days=1), published("g", "a", "1", "2" * 40))}
    db = LocalDb(tmp_path / "db")
    db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer, chunks=first))), log=lambda m: None)
    checked_long_ago(db)
    before = dict(LocalDb(tmp_path / "db").state["maven-hashes"])
    following = index_chunk(BASE + timedelta(days=8), published("g", "b", "1", "3" * 40))
    routes = {"restarted": central_routes({4: following}, chain="8", listed=[4, 3]),
              "gap": central_routes({9: following}, listed=[9, 8, 7, 6, 5]),
              "truncated": central_routes({4: Served(following[:-10])}, listed=[4, 3]),
              "no longer served": {**central_routes({5: following}, listed=[5, 4, 3]), "index.4.gz": None}}
    if change == "base too old":
        db.state["maven-hashes"] = {k: v for k, v in before.items() if k not in ("chunk", "chain")}
        db._write_state()
        before = dict(db.state["maven-hashes"])
        routes[change] = central_routes({4: following})
    outcome = db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**routes[change], "": never})),
                      log=lambda m: None)["maven-hashes"]
    assert outcome.startswith("failed")
    if change != "truncated":
        assert "binwitness db sync maven-hashes --full" in outcome
    assert LocalDb(tmp_path / "db").state["maven-hashes"] == before
    assert db.coordinates_for_sha1("3" * 40) == []
    assert db.coordinates_for_sha1("1" * 40) == [("g", "base", "1")]


def test_a_new_base_replaces_the_additions(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)])
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
              3: index_chunk(BASE + timedelta(days=1), published("g", "added", "1", "2" * 40))}
    db = LocalDb(tmp_path / "db")
    db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer, chunks=chunks))), log=lambda m: None)
    assert db.coordinates_for_sha1("2" * 40) == [("g", "added", "1")]
    rebuilt = java_db_layer(tmp_path, [("g", "rebuilt", "2", "3" * 40)])
    newer = BASE + timedelta(days=10)
    transport = ScriptedTransport(ghcr_routes(rebuilt, created=newer, chunks={2: chunks[2], 3: HeadOnly(chunks[3])}))
    assert db.sync(["maven-hashes"], full=True, fetcher=fetcher(transport), log=lambda m: None) == {
        "maven-hashes": "downloaded 1 jar hashes; no new additions on Central"}
    assert db.coordinates_for_sha1("2" * 40) == []
    assert db.coordinates_for_sha1("3" * 40) == [("g", "rebuilt", "2")]
    entry = db.state["maven-hashes"]
    assert (entry["base_as_of"], entry["data_as_of"], entry["records"], entry["chunk"]) == (iso(newer), iso(newer), 1, 3)


def test_a_new_base_is_kept_when_its_additions_fail(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)])
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
              3: index_chunk(BASE + timedelta(days=1), published("g", "added", "1", "2" * 40))}
    db = LocalDb(tmp_path / "db")
    db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(ghcr_routes(layer, chunks=chunks))), log=lambda m: None)
    rebuilt = java_db_layer(tmp_path, [("g", "rebuilt", "2", "3" * 40)])
    routes = ghcr_routes(rebuilt, created=BASE + timedelta(days=10))
    routes["nexus-maven-repository-index.properties"] = (503, b"")
    assert db.sync(["maven-hashes"], full=True, fetcher=fetcher(ScriptedTransport(routes)),
                   log=lambda m: None)["maven-hashes"].startswith("failed")
    assert db.coordinates_for_sha1("2" * 40) == []
    assert db.state["maven-hashes"]["chunk"] is None
    later = ScriptedTransport({**central_routes({2: chunks[2], 3: HeadOnly(chunks[3])}), "": never})
    assert db.sync(["maven-hashes"], fetcher=fetcher(later), log=lambda m: None)["maven-hashes"].endswith(
        "no new additions on Central")
    assert db.coordinates_for_sha1("3" * 40) == [("g", "rebuilt", "2")]


def days_ago(days):
    return datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=days)


def named(group, artifact, version):
    """As Central's index has had the jars since November 2026."""
    return {name: value for name, value in published(group, artifact, version, "").items() if name != "1"}


def synced(tmp_path, chunks, created=BASE, rows=(("g", "base", "1", "1" * 40),), **options):
    db = LocalDb(tmp_path / "db")
    transport = ScriptedTransport(ghcr_routes(java_db_layer(tmp_path, rows), created=created, chunks=chunks))
    return db, db.sync(["maven-hashes"], fetcher=fetcher(transport), log=lambda m: None, **options)["maven-hashes"]


def test_additions_without_sha1s_bring_names_and_leave_the_date_of_the_hashes(tmp_path):
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
              3: index_chunk(BASE + timedelta(days=1), published("g", "hashed", "1", "2" * 40)),
              4: index_chunk(BASE + timedelta(days=8), named("g", "named", "1"), named("g", "named", "1"), named("g", "base", "2")),
              # What came between is missing all the same.
              5: index_chunk(BASE + timedelta(days=15), published("g", "later", "1", "3" * 40))}
    db, outcome = synced(tmp_path, chunks)
    assert outcome == ("downloaded 1 jar hashes; applied Central's additions #3-#5; SHA-1s are missing since #4: jars published "
                       f"after {iso(BASE + timedelta(days=1))[:10]} are known by name, and not all by their hash")
    assert db.data_as_of("maven-hashes") == iso(BASE + timedelta(days=1))
    assert db.names_as_of() == iso(BASE + timedelta(days=15))
    assert [db.coordinates_for_sha1(d * 40) for d in "23"] == [[("g", "hashed", "1")], [("g", "later", "1")]]
    assert db.maven_groups("named") == ["g"] and db.maven_versions("g", "base") == ["1", "2"] and db.maven_released("g", "2")
    entry = db.state["maven-hashes"]
    assert (entry["recent_records"], entry["records"], entry["without_sha1"]) == (4, 3, 4)
    assert maven_names.Public(db).as_of() == max(maven_names.listed().as_of["maven-hashes"][:10], db.names_as_of()[:10])


def test_a_few_records_without_a_sha1_are_no_addition_without_them(tmp_path):
    jars = [published("g", "a", str(n), f"{n:040x}") for n in range(1, 200)]
    db, outcome = synced(tmp_path, {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
                                    3: index_chunk(BASE + timedelta(days=2), *jars, named("g", "a", "odd"))})
    assert outcome.endswith("applied Central's additions #3-#3") and db.data_as_of("maven-hashes") == iso(BASE + timedelta(days=2))


def test_an_addition_from_before_the_base_says_nothing_of_what_the_base_has(tmp_path):
    db, outcome = synced(tmp_path, {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
                                    3: index_chunk(BASE - timedelta(days=2), named("g", "a", "1"))})
    assert "SHA-1" not in outcome and db.data_as_of("maven-hashes") == db.names_as_of() == iso(BASE)


def _later(tmp_path, chunks, created, **options):
    """A sync eight days on, by when Trivy has built another base."""
    db = LocalDb(tmp_path / "db")
    checked_long_ago(db)
    layer = java_db_layer(tmp_path, [("g", "rebuilt", "2", "4" * 40)])
    routes = ghcr_routes(layer, created=created, chunks=chunks) if created else {**central_routes(chunks), "ghcr.io": never}
    db = LocalDb(tmp_path / "db")
    return db, db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(routes)), log=lambda m: None, **options)["maven-hashes"]


@pytest.mark.parametrize("known_before", [True, False])
def test_without_sha1s_in_the_additions_the_base_is_downloaded_again_after_a_month(tmp_path, known_before):
    base = days_ago(38)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              4: index_chunk(base + timedelta(days=9), named("g", "named", "1"))}
    synced(tmp_path, chunks if known_before else {n: chunks[n] for n in (2, 3)}, created=base)
    newer = days_ago(1)
    db, outcome = _later(tmp_path, {**chunks, 5: HeadOnly(index_chunk(days_ago(9)))} if known_before else chunks, newer)
    assert outcome == "downloaded 1 jar hashes; no new additions on Central"
    assert db.coordinates_for_sha1("4" * 40) == [("g", "rebuilt", "2")]
    assert db.data_as_of("maven-hashes") == db.names_as_of() == iso(newer) and db.state["maven-hashes"]["without_sha1"] is None


def test_what_a_new_base_will_have_is_not_downloaded_first(tmp_path):
    """Central lets an address have only so much of its index."""
    base = days_ago(60)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              4: index_chunk(base + timedelta(days=9), named("g", "named", "1")), 5: HeadOnly(index_chunk(days_ago(20), named("g", "named", "2"))),
              6: HeadOnly(index_chunk(days_ago(10), named("g", "named", "3"))), 7: index_chunk(days_ago(1), named("g", "named", "4"))}
    synced(tmp_path, {n: chunks[n] for n in (2, 3)}, created=base)
    db, outcome = _later(tmp_path, chunks, days_ago(2))
    assert outcome.startswith("downloaded 1 jar hashes; applied Central's additions #7-#7; SHA-1s are missing since #7")
    assert db.maven_versions("g", "named") == ["4"] and db.state["maven-hashes"]["checked"]


def test_the_additions_are_all_applied_when_there_is_no_newer_base(tmp_path):
    base, rows = days_ago(60), [("g", "base", "1", "1" * 40)]
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              4: index_chunk(base + timedelta(days=9), named("g", "named", "1")), 5: index_chunk(days_ago(10), named("g", "named", "2"))}
    layer = java_db_layer(tmp_path, rows)
    db = LocalDb(tmp_path / "db")
    for known in ((2, 3), (2, 3, 4, 5)):
        routes = ghcr_routes(layer, created=base, chunks={n: chunks[n] for n in known})
        outcome = LocalDb(tmp_path / "db").sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(routes)), log=lambda m: None)["maven-hashes"]
        checked_long_ago(db)
    assert outcome.startswith("up to date; applied Central's additions #4-#4; applied Central's additions #5-#5; SHA-1s are missing since #4")
    assert LocalDb(tmp_path / "db").maven_versions("g", "named") == ["1", "2"]


def test_additions_cut_short_go_on_at_the_next_sync_when_there_is_no_newer_base(tmp_path):
    base = days_ago(60)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              **{n: index_chunk(days_ago(50 - 5 * n), named("g", "named", str(n))) for n in (4, 5, 6)}}
    routes = ghcr_routes(java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)]), created=base)
    for known, last in (((2, 3), None), ((2, 3, 4, 5, 6), Limited(chunks[6])), ((2, 3, 4, 5, 6), chunks[6])):
        served = central_routes({n: chunks[n] for n in known} | ({6: last} if last else {}))
        db = LocalDb(tmp_path / "db")
        db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**routes, **served})), log=lambda m: None)
        if last is None:
            checked_long_ago(db)
    assert LocalDb(tmp_path / "db").maven_versions("g", "named") == ["4", "5", "6"]


def test_additions_to_a_new_base_that_were_cut_short_go_on_at_the_next_sync(tmp_path):
    """Central was looked at for the base before, a day ago: that says nothing of this one's."""
    base = days_ago(30)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=1), published("g", "a", "1", "2" * 40))}
    synced(tmp_path, chunks, created=base)
    newer = days_ago(20)
    chunks |= {3: HeadOnly(chunks[3]), 4: index_chunk(newer + timedelta(days=1), published("g", "b", "1", "3" * 40)),
               5: Limited(index_chunk(newer + timedelta(days=8), published("g", "c", "1", "4" * 40)))}
    db, outcome = synced(tmp_path, chunks, created=newer, rows=[("g", "rebuilt", "2", "5" * 40)], full=True)
    assert outcome.startswith("failed") and db.state["maven-hashes"]["chunk"] == 4
    chunks[5] = index_chunk(newer + timedelta(days=8), published("g", "c", "1", "4" * 40))
    db = LocalDb(tmp_path / "db")
    outcome = db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**central_routes(chunks), "ghcr.io": never})), log=lambda m: None)
    assert outcome["maven-hashes"].endswith("applied Central's additions #5-#5") and db.coordinates_for_sha1("4" * 40) == [("g", "c", "1")]


def test_lost_additions_that_cannot_be_had_again_are_not_taken_for_applied(tmp_path):
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))), 3: index_chunk(BASE + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              4: index_chunk(BASE + timedelta(days=8), published("g", "b", "1", "3" * 40))}
    synced(tmp_path, chunks)
    (tmp_path / "db" / localdb.RECENT_FILE).unlink()
    # Nothing was begun: that they are lost is said as before.
    def told():
        db = LocalDb(tmp_path / "db")
        db.coordinates_for_sha1("1" * 40)
        return db.stale()
    before = told()
    LocalDb(tmp_path / "db").sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({".index": (503, b""), "ghcr.io": never})), log=lambda m: None)
    assert len(before) == 1 and told() == before
    for third, outcome in ((Limited(chunks[3]), "failed"), (chunks[3], "base of")):
        db = LocalDb(tmp_path / "db")
        routes = {**central_routes({**chunks, 3: third}), "ghcr.io": never}
        assert db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport(routes)), log=lambda m: None)["maven-hashes"].startswith(outcome)
        db = LocalDb(tmp_path / "db")
        there = outcome != "failed"
        assert db.data_as_of("maven-hashes") == db.names_as_of() == iso(BASE + timedelta(days=8 if there else 0))
        assert db.coordinates_for_sha1("3" * 40) == ([("g", "b", "1")] if there else [])
        assert next(s for s in db.status() if s["name"] == "maven-hashes")["records"] == (3 if there else 1)


def test_no_hash_is_not_the_hash_of_those_that_have_none(tmp_path):
    db, _ = synced(tmp_path, {2: HeadOnly(index_chunk(BASE - timedelta(days=30))), 3: index_chunk(BASE + timedelta(days=5), named("g", "named", "1"))})
    assert db.maven_groups("named") == ["g"] and db.coordinates_for_sha1("") == []


def test_the_base_is_kept_for_a_month_or_for_as_long_as_was_asked_for(tmp_path):
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))), 3: index_chunk(BASE + timedelta(days=2), named("g", "named", "1"))}
    synced(tmp_path, chunks)
    _, outcome = _later(tmp_path, chunks, None)
    assert outcome == (f"base of {iso(BASE)[:10]} kept (downloaded again from {iso(BASE + timedelta(days=30))[:10]} on, as Central's additions "
                       f"have no SHA-1s); no new additions on Central; SHA-1s are missing since #3: jars published after {iso(BASE)[:10]} are known by name, and not all by their hash")
    (tmp_path / "old").mkdir()
    base = days_ago(90)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=2), named("g", "named", "1"))}
    synced(tmp_path / "old", chunks, created=base)
    db, outcome = _later(tmp_path / "old", chunks, None, hashes_every=365)
    assert outcome.startswith(f"base of {iso(base)[:10]} kept (downloaded again after 365 days); ") and db.data_as_of("maven-hashes") == iso(base)


def test_the_days_asked_for_are_those_of_the_base_though_hashes_came_later(tmp_path):
    base = days_ago(70)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=40), published("g", "a", "1", "2" * 40)),
              4: index_chunk(base + timedelta(days=47), named("g", "named", "1"))}
    db, _ = synced(tmp_path, chunks, created=base)
    assert localdb.renewal_of_hashes(db.state["maven-hashes"], None) == iso(base + timedelta(days=70))
    db, outcome = _later(tmp_path, {**chunks, 5: HeadOnly(index_chunk(days_ago(9)))}, days_ago(1), hashes_every=60)
    assert outcome.startswith("downloaded 1 jar hashes")
    entry = {"base_as_of": iso(base), "data_as_of": iso(base + timedelta(days=170)), "without_sha1": 9}
    assert localdb.renewal_of_hashes(entry, None) == iso(base + timedelta(days=180))


def test_a_copy_not_synced_for_long_takes_the_additions_when_they_have_sha1s(tmp_path):
    base = days_ago(90)
    chunks = {2: HeadOnly(index_chunk(base - timedelta(days=30))), 3: index_chunk(base + timedelta(days=2), published("g", "a", "1", "2" * 40))}
    synced(tmp_path, chunks, created=base)
    last = days_ago(3)
    db, outcome = _later(tmp_path, {**chunks, 4: index_chunk(last, published("g", "a", "2", "3" * 40))}, None)
    assert outcome == f"base of {iso(base)[:10]} kept (downloaded again after 180 days); applied Central's additions #4-#4"
    assert db.data_as_of("maven-hashes") == iso(last)


def _as_before_1_22_1(tmp_path, base_as_of, data_as_of, **more):
    """What an earlier version wrote of a copy: that it is as new as the last addition, whatever that had."""
    state = json.loads((tmp_path / "db/state.json").read_text())
    state["maven-hashes"] = {k: v for k, v in state["maven-hashes"].items() if k not in ("names_as_of", "without_sha1")} | {
        "base_as_of": base_as_of, "data_as_of": data_as_of, **more}
    (tmp_path / "db/state.json").write_text(json.dumps(state))
    return LocalDb.open(tmp_path / "db")


@pytest.mark.parametrize("base_as_of, told, true, chunk", [
    ("2026-10-29T01:10:12Z", "2026-12-26T10:11:22Z", "2026-10-29T01:10:12Z", None),
    ("2026-08-01T01:10:12Z", "2026-12-26T10:11:22Z", "2026-10-22T16:29:55Z", None),
    # Nothing came after the last addition with SHA-1s, or after the base: what it says is so.
    ("2026-08-01T01:10:12Z", "2026-09-10T10:11:22Z", "2026-09-10T10:11:22Z", 3),
    ("2026-12-01T01:10:12Z", "2026-12-01T01:10:12Z", "2026-12-01T01:10:12Z", 3)])
def test_a_copy_of_an_earlier_version_does_not_go_on_saying_that_it_has_the_hashes(tmp_path, base_as_of, told, true, chunk):
    synced(tmp_path, {3: index_chunk(BASE - timedelta(days=30))})
    db = _as_before_1_22_1(tmp_path, base_as_of, told)
    assert db.data_as_of("maven-hashes") == true
    db.coordinates_for_sha1("1" * 40)
    assert db.provenance()["maven-hashes"]["data_as_of"] == true and db.stale() == []
    row = next(s for s in db.status() if s["name"] == "maven-hashes")
    assert (row["data_as_of"], row["chunk"]) == (true, chunk)
    assert db.hashes_end() == (None if chunk else true[:10])


def test_the_next_sync_sets_a_copy_of_an_earlier_version_right(tmp_path):
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))), 3: index_chunk(BASE + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              4: index_chunk(BASE + timedelta(days=9), named("g", "named", "1"))}
    synced(tmp_path, {n: chunks[n] for n in (2, 3)})
    _as_before_1_22_1(tmp_path, iso(BASE), iso(BASE + timedelta(days=9)), chunk=4)
    # Not asked for again: a base that is new enough, though Central was looked at today.
    db = LocalDb(tmp_path / "db")
    db.sync(["maven-hashes"], fetcher=fetcher(ScriptedTransport({**central_routes(chunks), "ghcr.io": never})), log=lambda m: None)
    assert db.data_as_of("maven-hashes") == iso(BASE + timedelta(days=1)) and db.names_as_of() == iso(BASE + timedelta(days=9))
    assert db.maven_groups("named") == ["g"] and db.coordinates_for_sha1("2" * 40) == [("g", "a", "1")]
    assert db.state["maven-hashes"]["recent_records"] == 2


def test_status_tells_up_to_when_there_are_hashes_and_when_the_base_is_replaced(tmp_path, capsys):
    synced(tmp_path, {2: HeadOnly(index_chunk(BASE - timedelta(days=30))), 3: index_chunk(BASE + timedelta(days=5), named("g", "named", "1"))})
    directory = str(tmp_path / "db")
    assert main(["db", "status", "--db-dir", directory]) == 0
    out = capsys.readouterr().out
    assert f"data as of {iso(BASE)[:10]}" in out and f"replaced after {BASE + timedelta(days=30):%Y-%m-%d}" in out
    assert f"SHA-1s are missing since #3: jars published after {iso(BASE)[:10]} are known by name, and not all by their hash" in out
    assert main(["db", "status", "--db-dir", directory, "--hashes-every", "50"]) == 0
    assert f"replaced after {BASE + timedelta(days=50):%Y-%m-%d}" in capsys.readouterr().out


@pytest.mark.parametrize("without", [True, False])
def test_an_offline_scan_says_from_when_on_the_index_has_no_hashes(tmp_path, without):
    (tmp_path / "in").mkdir()
    with zipfile.ZipFile(tmp_path / "in/some.jar", "w") as archive:
        archive.writestr("com/acme/A.class", b"\xca\xfe\xba\xbe")
    addition = named("g", "named", "1") if without else published("g", "named", "1", "5" * 40)
    db, _ = synced(tmp_path, {2: HeadOnly(index_chunk(BASE - timedelta(days=30))), 3: index_chunk(BASE + timedelta(days=5), addition)})
    result = scan([tmp_path / "in"], Net(cache_dir=tmp_path / "cache", offline=True), Options(), db=LocalDb.open(tmp_path / "db"), log=lambda m: None)
    told = [w for w in result["warnings"] if "not identified offline" in w]
    assert told == ([f"1 jar not identified offline: the local maven-hashes dataset does not have the SHA-1 of every jar published after {iso(BASE)[:10]}; an online "
                     "scan, or `binwitness db sync maven-hashes --full` before this one, can tell whether it is one of those"] if without else [])


def test_rate_limit_stops_at_once_and_keeps_what_was_applied(tmp_path):
    layer = java_db_layer(tmp_path, [("g", "base", "1", "1" * 40)])
    chunks = {2: HeadOnly(index_chunk(BASE - timedelta(days=30))),
              3: index_chunk(BASE + timedelta(days=1), published("g", "a", "1", "2" * 40)),
              4: Limited(index_chunk(BASE + timedelta(days=5)))}
    db = LocalDb(tmp_path / "db")
    transport, refused = ScriptedTransport(ghcr_routes(layer, chunks=chunks)), Limited.refused
    outcome = db.sync(["maven-hashes"], fetcher=fetcher(transport), log=lambda m: None)["maven-hashes"]
    assert outcome.startswith("failed") and "try again in 24.0 hours" in outcome
    assert Limited.refused == refused + 1
    assert db.state["maven-hashes"]["chunk"] == 3
    assert db.coordinates_for_sha1("2" * 40) == [("g", "a", "1")]
    chunks[4] = index_chunk(BASE + timedelta(days=8), published("g", "b", "1", "3" * 40))
    later = ScriptedTransport({**central_routes({4: chunks[4]}, listed=[4, 3, 2]), "": never})
    assert db.sync(["maven-hashes"], fetcher=fetcher(later), log=lambda m: None)["maven-hashes"].endswith(
        "applied Central's additions #4-#4")
    assert db.coordinates_for_sha1("3" * 40) == [("g", "b", "1")]


# ---- scanning with local datasets ----------------------------------------------------------------------

def installed(tmp_path, hashes, records=None):
    db = LocalDb(tmp_path / "db")
    catalog = {"dateReleased": "2026-10-28", "vulnerabilities": [{"cveID": "CVE-2023-0001", "dateAdded": "2024-02-02"}]}
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*(records or RECORDS.values())), "known_exploited": catalog,
                                   **ghcr_routes(java_db_layer(tmp_path, hashes))})
    outcomes = db.sync(expand(["java"]), fetcher=fetcher(transport), log=lambda m: None)
    assert not any(o.startswith("failed") for o in outcomes.values())
    return LocalDb.open(tmp_path / "db")


@pytest.fixture
def bundle(tmp_path):
    path = tmp_path / "bundle.zip"
    path.write_bytes(make_zip({"lib/lib-1.0.jar": PUBLISHED, "lib/netty-all-4.1.54.Final.jar": NETTY_ALL,
                               "lib/service-1.0-SNAPSHOT.jar": make_jar("com.acme", "service", "1.0-SNAPSHOT"),
                               "lib/private.jar": make_zip({"x/Y.class": b"\xca\xfe"})}))
    return path


def test_a_groupid_released_a_version_when_any_artifact_of_it_has_it(tmp_path):
    db = installed(tmp_path, [("org.example", "lib", "1.0", "1" * 40), ("org.example", "more", "1.1", "2" * 40)])
    assert [db.maven_released(*of) for of in (("org.example", "1.0"), ("org.example", "1.1"), ("org.example", "2.0"), ("org", "1.0"))] == [
        True, True, False, False]


def test_local_lookup_needs_no_network(tmp_path, bundle):
    db = installed(tmp_path, [("org.example", "lib", "1.0", hashlib.sha1(PUBLISHED).hexdigest()),
                              ("io.netty", "netty-all", "4.1.54.Final", hashlib.sha1(NETTY_ALL).hexdigest())])
    transport = ScriptedTransport({"": never})
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=transport)
    result = scan([bundle], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None, db=db)
    assert transport.calls == []
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    assert lib["confidence"] == "exact" and "local copy" in lib["evidence"][0]["method"]
    assert lib["vulnerabilities"] == ["CVE-2023-0001"]
    assert result["vulnerabilities"]["CVE-2023-0001"]["kev_date_added"] == "2024-02-02"
    assert set(result["data_sources"]["local"]) == {"osv-maven", "kev", "maven-hashes"}
    assert result["options"]["lookup"] == "local"
    assert not [w for w in result["warnings"] if "license lookup failed" in w]
    # Absent from the index is not the same as unknown to every registry; local mode cannot tell.
    assert [u["reason"] for u in result["unidentified"]] == [OFFLINE_UNKNOWN]
    # Licenses are not in the datasets; the warnings say which results are missing and where they come from.
    unknown = [c for c in result["components"] if c["license"]["family"] == "unknown"]
    assert unknown
    assert f"license unknown for {len(unknown)} components: the registry's answer is not in the cache, and this " \
           "scan does not go online (binwitness cache wanted lists the public Maven artifacts among them, to look up on a " \
           "machine that does)" in result["warnings"]
    offline = next(w for w in result["warnings"] if w.startswith("offline: "))
    hosts = dict(part.rsplit(" ", 1) for part in offline.split("(", 1)[1].rstrip(")").split(", "))
    assert sum(map(int, hosts.values())) == int(offline.split()[1])
    # License lookups, and the version list of netty-codec-http, which the hash index has no jar of.
    assert set(hosts) == {"api.deps.dev", "repo1.maven.org"}
    # The index holds lib 1.0 only, so the 1.1 that the advisory calls fixed may well be published since.
    assert lib["upgrade"]["verdict"] == "unverified" and "(1.1) is not in the local hash index" in lib["upgrade"]["reason"]
    codec = next(c for c in result["components"] if c["name"] == "io.netty:netty-codec-http")
    assert codec["upgrade"]["verdict"] == "unverified" and "offline" in codec["upgrade"]["reason"]
    assert result["summary"]["incomplete"]["upgrade_versions_not_checked"] == 2
    # The index is installed: the jar it lacks is not blamed on a missing dataset.
    assert not [w for w in result["warnings"] if "db sync maven-hashes" in w]
    assert "db sync maven-hashes" not in render_summary(result)


@pytest.mark.parametrize("missing", [["osv-maven"], ["kev"], ["maven-hashes"], ["osv-maven", "maven-hashes"], []], ids=" ".join)
def test_what_a_dataset_would_have_answered_is_said_with_the_command_that_installs_it(tmp_path, missing):
    db = installed(tmp_path, [("org.example", "lib", "1.0", hashlib.sha1(PUBLISHED).hexdigest())])
    db.remove(missing)
    db = LocalDb.open(tmp_path / "db")
    (tmp_path / "lib-1.0.jar").write_bytes(PUBLISHED)

    def scanned(**options):
        net = Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({"": never}))
        return scan([tmp_path / "lib-1.0.jar"], net, Options(**options), log=lambda m: None, db=db)
    result = scanned()
    assert result["components"] and result["summary"].get("datasets_to_install", []) == missing
    command = f"binwitness db sync {' '.join(missing)} installs data that this scan did not have"
    assert (f"\n             {command}\n" in render_summary(result)) is bool(missing)
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "binwitness.json").write_text(json.dumps(result), "utf-8")
    service = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(cache_dir=tmp_path / "c", offline=True))
    assert service.overview(service.open_result(str(tmp_path / "out"))["scan_id"])["coverage"].get("to_install") == (command if missing else None)
    page = report.write(result, tmp_path, tmp_path).read_text("utf-8")
    assert [name for name in ("osv-maven", "kev", "maven-hashes") if f"; binwitness db sync {name} installs data that this scan did not have." in page] == sorted(
        missing, key="osv-maven kev maven-hashes".index)
    # A scan that is to ask the services alone reads none of them.
    assert "datasets_to_install" not in scanned(lookup="online")["summary"]
    if missing != ["maven-hashes"]:
        assert not {"osv-maven", "kev"}.intersection(scanned(vulnerabilities=False)["summary"].get("datasets_to_install", []))


def test_a_dataset_is_named_only_for_an_ecosystem_that_is_there_and_if_there_is_no_network(tmp_path):
    db = LocalDb.open(tmp_path / "db")
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "requirements.txt").write_text("flask==1.0\n", "utf-8")
    offline = Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({"": never}))
    result = scan([tmp_path / "in"], offline, Options(lookup="local"), log=lambda m: None, db=db)
    assert db is None and result["summary"]["datasets_to_install"] == ["osv-pypi"]
    # A service that is down is no reason to install anything.
    down = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"": 503}), sleep=lambda s: None)
    result = scan([tmp_path / "in"], down, Options(lookup="auto"), log=lambda m: None, db=db)
    assert result["summary"]["incomplete"]["vulnerabilities_not_checked"] == 1 and "datasets_to_install" not in result["summary"]


def test_an_offline_scan_without_the_hash_index_says_how_to_identify_jars_locally(tmp_path, bundle):
    db = installed(tmp_path, [])
    db.remove(["maven-hashes"])
    db = LocalDb.open(tmp_path / "db")
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({"": never}))
    result = scan([bundle], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None, db=db)
    assert result["options"]["lookup"] == "local"
    # The jars that declare their coordinates are named all the same; the one that declares none is not.
    assert [u["filename"] for u in result["unidentified"]] == ["private.jar"]
    assert ("1 jar not identified offline: the Maven Central hash index is not installed; `binwitness db sync "
            "maven-hashes` installs it, and an offline scan then identifies the published ones") in result["warnings"]
    assert "tip          1 jar not identified offline: the Maven Central hash index is not installed" \
        in render_summary(result)
    # Replaying an online scan's cache: the index would not be asked.
    replay = scan([bundle], net, Options(first_party_groups=("com.acme",), scan_js=False, lookup="online"),
                  log=lambda m: None)
    assert replay["unidentified"] and not [w for w in replay["warnings"] if "db sync maven-hashes" in w]
    assert "db sync maven-hashes" not in render_summary(replay)


def test_auto_lookup_asks_online_only_for_what_the_index_lacks(tmp_path, bundle):
    db = installed(tmp_path, [("org.example", "lib", "1.0", hashlib.sha1(PUBLISHED).hexdigest())])
    transport = ScriptedTransport(routes(querybatch=never, known_exploited=never))
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    result = scan([bundle], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None, db=db)
    hash_lookups = [url for _, url, _ in transport.calls if "hash.value=" in url]
    indexed = urllib.parse.quote(base64.b64encode(hashlib.sha1(PUBLISHED).digest()).decode(), safe="")
    assert len(hash_lookups) == 2 and not any(indexed in url for url in hash_lookups)  # netty-all, private.jar
    assert {c["name"] for c in result["components"]} >= {"org.example:lib", "io.netty:netty-all"}
    assert result["options"]["lookup"] == "auto"


def test_local_and_online_vulnerability_answers_agree(tmp_path, bundle):
    online = scan([bundle], Net(cache_dir=tmp_path / "online", transport=ScriptedTransport(routes()), sleep=lambda s: None),
                  Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None)
    db = installed(tmp_path, [])
    local = scan([bundle], Net(cache_dir=tmp_path / "local", transport=ScriptedTransport(routes()), sleep=lambda s: None),
                 Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None, db=db)
    assert online["vulnerabilities"].keys() == local["vulnerabilities"].keys() != set()
    assert ({c["purl"]: c["vulnerabilities"] for c in online["components"]}
            == {c["purl"]: c["vulnerabilities"] for c in local["components"]})


def test_stale_datasets_are_reported(tmp_path):
    db = installed(tmp_path, [])
    db.kev()
    assert db.stale() == []
    assert "kev was last synced 10 days ago" in db.stale(now=time.time() + 10 * 86400)[0]
    # Datasets synced together are one line, not one each.
    db.used.add("epss")
    db.state["epss"] = dict(db.state["kev"])
    assert db.stale(now=time.time() + 10 * 86400) == [
        "local datasets epss, kev were last synced 10 days ago; run `binwitness db sync`"]


def test_cli_db_commands(tmp_path, capsys):
    assert main(["db", "sync", "--db-dir", str(tmp_path)]) == 2
    assert "osv-maven" in capsys.readouterr().err
    assert main(["db", "sync", "bogus", "--db-dir", str(tmp_path)]) == 2
    assert main(["db", "status", "--db-dir", str(tmp_path)]) == 0
    assert "not installed" in capsys.readouterr().out


def test_cli_db_status_tells_what_the_next_sync_will_do(tmp_path, capsys):
    db = installed(tmp_path, [])
    directory = str(tmp_path / "db")
    assert main(["db", "status", "--db-dir", directory]) == 0
    out = capsys.readouterr().out
    base = BASE.strftime("%Y-%m-%d")
    assert f"base {base}, replaced after {(BASE + timedelta(days=180)):%Y-%m-%d}" in out
    assert f"additions up to #{db.state['maven-hashes']['chunk']} (0 records), checked {localdb._now()[:10]}" in out
    assert "run `binwitness db sync`" not in out and "nothing installed" not in out
    # A copy installed before additions existed, last synced a while ago.
    state = json.loads((tmp_path / "db" / "state.json").read_text())
    for key in ("base_as_of", "chunk", "checked"):
        state["maven-hashes"].pop(key)
    state["kev"]["synced"] = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat(timespec="seconds")
    (tmp_path / "db" / "state.json").write_text(json.dumps(state))
    assert main(["db", "status", "--db-dir", directory, "--hashes-every", "30"]) == 0
    out = capsys.readouterr().out
    assert "additions not applied yet; the next sync applies them" in out
    assert f"replaced after {(datetime.fromisoformat(state['maven-hashes']['data_as_of'][:19]) + timedelta(days=30)):%Y-%m-%d}" in out
    assert "last synced more than 7 days ago: kev; run `binwitness db sync`" in out


def test_an_advisory_under_the_groupid_that_the_packages_are_in_counts_for_the_file(tmp_path):
    """hsqldb 1.8.0.10 is on Central as hsqldb:hsqldb and as org.hsqldb:hsqldb, one file, and the index has the first."""
    jar, rebuilt = make_zip({"org/hsqldb/Server.class": b"\xca\xfe\xba\xbe"}), make_zip({"org/hsqldb/Server.class": b"\xca\xfe\xba\xbf"})
    listing = dict(name="org.hsqldb:hsqldb", events=[{"introduced": "0"}, {"fixed": "2.7.1"}])
    named = advisory("GHSA-1", **listing)
    named["affected"][0]["versions"] = ["1.8.0.10", "2.0.0"]
    # Its versions are not of a release that is known to be there: not told of a file that has another name.
    unlisted = advisory("GHSA-2", **listing)
    db = installed(tmp_path, [("hsqldb", "hsqldb", "1.8.0.10", hashlib.sha1(jar).hexdigest()),
                              ("hsqldb", "hsqldb", "1.8.0.7", hashlib.sha1(rebuilt).hexdigest()),
                              ("org.hsqldb", "hsqldb", "2.0.0", "1" * 40), ("com.other", "hsqldb", "1.0", "2" * 40)],
                   [named, unlisted, advisory("GHSA-3", "com.other:hsqldb")])
    delivery = tmp_path / "app.zip"
    delivery.write_bytes(make_zip({"lib/hsqldb-1.8.0.10.jar": jar, "lib/hsqldb-1.8.0.7.jar": rebuilt}))
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({"": never}))
    result = scan([delivery], net, Options(scan_js=False), log=lambda m: None, db=db)
    assert {c["purl"]: c["vulnerabilities"] for c in result["components"]} == {
        "pkg:maven/hsqldb/hsqldb@1.8.0.10": ["GHSA-1"], "pkg:maven/hsqldb/hsqldb@1.8.0.7": []}
    found = result["vulnerabilities"]["GHSA-1"]["affects"]["pkg:maven/hsqldb/hsqldb@1.8.0.10"]
    assert (found["via"], found["fixed"]) == ("pkg:maven/org.hsqldb/hsqldb@1.8.0.10", ["2.7.1"])
    # That it was published there is not known, only that an advisory lists it.
    assert not any("also_published_as" in f for c in result["components"] for f in c["files"])


def test_namesakes_are_the_groupids_that_a_file_may_have_been_published_under_besides(tmp_path):
    def namesakes(indexed, package, *others):
        versions = {indexed[:2]: ["1.0", indexed[2]], **{other[:2]: list(other[2:]) for other in others}}
        hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, f"{indexed[1]}-{indexed[2]}.jar",
                                OneCoordinateIndex({REPUBLISHED: indexed}, versions), package=lambda: package)
        return hit["namesakes"]
    client = ("org.danbrough.ktor", "client", "2.2.4")
    assert namesakes(client, "io.ktor.client", ("io.ktor", "client", "2.2.3"), ("com.other", "client", "2.2.3")) == [
        ("io.ktor", "client", "2.2.4")]
    # The index has that release, as another file.
    assert namesakes(client, "io.ktor.client", ("io.ktor", "client", "2.2.3", "2.2.4")) == []
    assert namesakes(("com.mirror", "spring-core", "1.1.1"), "org.springframework.core", ("org.springframework", "spring-core", "1.0")) == [
        ("org.springframework", "spring-core", "1.1.1")]
    # One groupId ends as the other does, or as packages without a domain begin.
    assert namesakes(("org.dnsjava", "dnsjava", "2.0.6"), "org.xbill.DNS", ("dnsjava", "dnsjava", "2.0.8")) == [
        ("dnsjava", "dnsjava", "2.0.6")]
    assert namesakes(("com.sun.phobos", "freemarker", "2.3.9"), "freemarker.core", ("org.freemarker", "freemarker", "2.3.10")) == [
        ("org.freemarker", "freemarker", "2.3.9")]
    assert namesakes(("com.sun.phobos", "freemarker", "2.3.9"), None, ("org.freemarker", "freemarker", "2.3.10")) == []
    # The packages are in the groupId that the index has.
    assert namesakes(("io.ktor", "client", "2.2.4"), "io.ktor.client", ("io.ktor.client", "client", "2.2.3")) == []


def test_an_offline_scan_counts_the_scripts_it_could_not_look_up(tmp_path):
    db = installed(tmp_path, [])
    delivery = tmp_path / "site.zip"
    delivery.write_bytes(make_zip({"static/js/widget.js": b"(function(){var a=1;})();\n" * 50,
                                   "static/js/other.js": b"(function(){var b=2;})();\n" * 50}))
    transport = ScriptedTransport({"": never})
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=transport)
    result = scan([delivery], net, Options(), log=lambda m: None, db=db)
    assert transport.calls == []
    assert not [w for w in result["warnings"] if w.startswith("script lookup failed")]
    assert result["summary"]["incomplete"]["scripts_not_looked_up"] == 2
    assert sorted(result["unmatched_scripts"]) == ["site.zip!/static/js/other.js", "site.zip!/static/js/widget.js"]
    offline = next(w for w in result["warnings"] if w.startswith("offline: "))
    assert "data.jsdelivr.com 2" in offline


def test_cli_offline_online_replays_the_cache_without_datasets(tmp_path):
    db = installed(tmp_path, [])
    jar = tmp_path / "x.jar"
    jar.write_bytes(make_zip({"x/Y.class": b"\xca\xfe"}))
    common = [str(jar), "--offline", "--no-licenses", "--cache-dir", str(tmp_path / "cache"), "--db-dir", str(db.directory)]
    main(["scan", *common, "-o", str(tmp_path / "replay"), "--lookup", "online"])
    main(["scan", *common, "-o", str(tmp_path / "local")])
    replay = json.loads((tmp_path / "replay" / "binwitness.json").read_text())
    local = json.loads((tmp_path / "local" / "binwitness.json").read_text())
    assert (replay["options"]["lookup"], replay["data_sources"]["local"]) == ("online", {})
    # No findings, so the KEV catalog was not consulted.
    assert local["options"]["lookup"] == "local" and set(local["data_sources"]["local"]) == {"maven-hashes"}


def test_default_dataset_dir_is_not_a_cache_shard(monkeypatch, tmp_path):
    monkeypatch.delenv("BINWITNESS_DB", raising=False)
    monkeypatch.setenv("BINWITNESS_CACHE", str(tmp_path))
    first = localdb.default_db_dir().relative_to(tmp_path).parts[0]
    assert len(first) != 2 or not all(c in "0123456789abcdef" for c in first)


# ---- one file, several coordinates ---------------------------------------------------------------------

class OneCoordinateIndex:
    """The local index as Trivy builds it: each file under a single coordinate, so an artifact whose file was
    republished unchanged has no file for that version."""

    def __init__(self, entries, versions=None):
        self.entries, self.versions = entries, versions or {}

    def has(self, name):
        return name == "maven-hashes"

    def coordinates_for_sha1(self, sha1):
        return [self.entries[sha1]] if sha1 in self.entries else []

    def maven_groups(self, artifact):
        return sorted({group for group, other in self.versions if other == artifact})

    def maven_versions(self, group, artifact):
        return list(self.versions.get((group, artifact), []))

    def maven_released(self, group, version):
        return any(version in versions for (other, _), versions in self.versions.items() if other == group)


def deps_dev_answer(*coordinates):
    return {"results": [{"version": {"versionKey": {"system": "MAVEN", "name": f"{g}:{a}", "version": v},
                                     "licenses": ["Apache-2.0"]}} for g, a, v in coordinates]}


REPUBLISHED = "81" * 20
NETBEANS = ("org.netbeans.external", "org-apache-commons-io", "RELEASE113")
COMMONS_IO = ("commons-io", "commons-io", "2.6")
INDEX = OneCoordinateIndex({REPUBLISHED: NETBEANS}, {
    NETBEANS[:2]: ["RELEASE90", "RELEASE113"], COMMONS_IO[:2]: ["2.5", "2.7"],
    ("org.lucee", "commons-io"): ["2.4.0", "2.6.0", "2.8.0"]})


def quiet_net(tmp_path, offline=False):
    return Net(cache_dir=tmp_path / "cache", offline=offline, transport=ScriptedTransport({"": never}),
               sleep=lambda s: None)


def test_a_republished_jar_takes_the_coordinates_it_declares_when_the_index_has_no_file_under_them(tmp_path):
    net = quiet_net(tmp_path)
    hit = maven.lookup_hash(net, REPUBLISHED, "commons-io-2.6.jar", INDEX, COMMONS_IO)
    assert (hit["coordinate"], hit["named_by"], hit["alternatives"]) == (COMMONS_IO, "pom.properties", [NETBEANS])
    # Renamed, it still declares them.
    assert maven.lookup_hash(net, REPUBLISHED, "io.jar", INDEX, COMMONS_IO)["coordinate"] == COMMONS_IO
    # A file for 2.6 under commons-io is another file than this one, which is then NetBeans' own.
    taken = OneCoordinateIndex(INDEX.entries, {**INDEX.versions, COMMONS_IO[:2]: ["2.5", "2.6", "2.7"]})
    hit = maven.lookup_hash(net, REPUBLISHED, "commons-io-2.6.jar", taken, COMMONS_IO)
    assert (hit["coordinate"], "named_by" in hit) == (NETBEANS, False)
    # Coordinates the index does not know at all are not taken on the jar's word.
    unknown = OneCoordinateIndex(INDEX.entries, {NETBEANS[:2]: ["RELEASE113"]})
    assert maven.lookup_hash(net, REPUBLISHED, "commons-io-2.6.jar", unknown, COMMONS_IO)["coordinate"] == NETBEANS
    # Nor the version of the project's own release in its pom.properties, which lacks a variant suffix or
    # names a snapshot.
    own = ("com.example", "driver", "7.4.1.jre8")
    index = OneCoordinateIndex({REPUBLISHED: own}, {own[:2]: ["7.4.0.jre8", "7.4.1.jre8", "7.4.1.jre11"]})
    for version in ("7.4.1", "7.4.1-SNAPSHOT"):
        hit = maven.lookup_hash(net, REPUBLISHED, "driver-7.4.1.jre8.jar", index, (*own[:2], version))
        assert (hit["coordinate"], "named_by" in hit) == (own, False)
    # Nor are those of a library the jar merely carries: they neither name the file nor the indexed artifact.
    carried = ("org.example", "inner-lib", "1.0")
    inside = OneCoordinateIndex(INDEX.entries, {**INDEX.versions, carried[:2]: ["0.9", "1.1"]})
    assert maven.lookup_hash(net, REPUBLISHED, "bundle.jar", inside, carried)["coordinate"] == NETBEANS
    assert net.offline_misses == 0


def test_the_index_coordinate_that_names_the_file_needs_no_request(tmp_path):
    hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, "org-apache-commons-io-RELEASE113.jar", INDEX)
    assert (hit["coordinate"], hit["source"]) == (NETBEANS, "Maven Central index, local copy")


def test_a_cached_registry_answer_does_not_change_the_coordinates_a_local_scan_gives(tmp_path):
    online = Net(cache_dir=tmp_path / "cache", sleep=lambda s: None, transport=ScriptedTransport(
        {"api.deps.dev": deps_dev_answer(("org.lucee", "commons-io", "2.6.0"), COMMONS_IO, NETBEANS)}))
    assert maven.lookup_hash(online, REPUBLISHED, "io.jar")["coordinate"] == COMMONS_IO
    for cache in ("cache", "empty"):
        offline = Net(cache_dir=tmp_path / cache, offline=True, transport=ScriptedTransport({"": never}))
        for filename in ("commons-io-2.6.jar", "io.jar"):
            assert maven.lookup_hash(offline, REPUBLISHED, filename, INDEX, COMMONS_IO)["coordinate"] == COMMONS_IO
        assert maven.lookup_hash(offline, REPUBLISHED, "commons-io-2.6.jar", INDEX)["coordinate"] == COMMONS_IO
        assert maven.lookup_hash(offline, REPUBLISHED, "io.jar", INDEX)["coordinate"] == NETBEANS
        assert offline.offline_misses == 0


def test_offline_finds_in_the_cache_what_the_index_lacks(tmp_path):
    elsewhere = "a2" * 20
    online = Net(cache_dir=tmp_path / "cache", sleep=lambda s: None, transport=ScriptedTransport(
        {"api.deps.dev": deps_dev_answer(("com.android.tools", "r8", "3.3.75"))}))
    maven.lookup_hash(online, elsewhere, "r8-3.3.75.jar")
    offline = Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({"": never}))
    assert maven.lookup_hash(offline, elsewhere, "r8-3.3.75.jar", INDEX)["coordinate"] == (
        "com.android.tools", "r8", "3.3.75")


def test_the_jar_s_own_coordinate_names_the_original_of_a_republished_file(tmp_path):
    shared = "c3" * 20
    transport = ScriptedTransport({"api.deps.dev": deps_dev_answer(("org.example.mirror", "json-lib", "2.4"),
                                                                   ("net.sf.json-lib", "json-lib", "2.4"))})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    original = ("net.sf.json-lib", "json-lib", "2.4")
    assert maven.lookup_hash(net, shared, "json-lib-2.4-jdk15.jar", declared=original)["coordinate"] == original
    # The index filed it under the republisher, whose name fits the file just as well.
    index = OneCoordinateIndex({shared: ("org.example.mirror", "json-lib", "2.4")},
                               {("org.example.mirror", "json-lib"): ["2.4"], original[:2]: ["2.3"]})
    quiet = quiet_net(tmp_path / "other")
    assert maven.lookup_hash(quiet, shared, "json-lib-2.4-jdk15.jar", index, original)["coordinate"] == original
    agreeing = OneCoordinateIndex({shared: original}, {original[:2]: ["2.3", "2.4"]})
    assert maven.lookup_hash(quiet, shared, "json-lib-2.4-jdk15.jar", agreeing, original)["coordinate"] == original


ACTIVATION = "d4" * 20
GFW = ("one.gfw", "activation", "1.1.1")
JAVAX_ACTIVATION = ("javax.activation", "activation", "1.1.1")
ACTIVATION_LINES = {GFW[:2]: ["1.1.1"], JAVAX_ACTIVATION[:2]: ["1.1", "1.1-rev-1"],
                    ("eu.ocathain.javax.activation", "activation"): ["1.1.1"], ("jaxb", "activation"): ["1.0.2"]}


def test_a_one_off_republication_that_fits_the_file_name_gives_way_to_the_groupid_of_the_packages(tmp_path):
    # The jar has no pom.properties; the index filed it under the republisher, whose name fits the file.
    index = OneCoordinateIndex({ACTIVATION: GFW}, ACTIVATION_LINES)
    net = quiet_net(tmp_path, offline=True)
    hit = maven.lookup_hash(net, ACTIVATION, "activation-1.1.1.jar", index, package=lambda: "javax.activation")
    assert (hit["coordinate"], hit["named_by"], hit["alternatives"]) == (JAVAX_ACTIVATION, "packages", [GFW])
    # An online scan, which sees both coordinates, names it the same.
    online = Net(cache_dir=tmp_path / "online", sleep=lambda s: None,
                 transport=ScriptedTransport({"api.deps.dev": deps_dev_answer(GFW, JAVAX_ACTIVATION)}))
    assert maven.lookup_hash(online, ACTIVATION, "activation-1.1.1.jar",
                             package=lambda: "javax.activation")["coordinate"] == JAVAX_ACTIVATION
    assert net.offline_misses == 0


def test_the_indexed_coordinate_that_fits_the_file_name_stays_unless_it_is_a_one_off_outside_the_packages(tmp_path):
    net = quiet_net(tmp_path, offline=True)

    def named(index, filename, package):
        hit = maven.lookup_hash(net, ACTIVATION, filename, index, package=lambda: package)
        return hit["coordinate"], "named_by" in hit

    # A project that moved its groupId and kept its packages goes on releasing under the new one.
    groovy = ("org.apache.groovy", "groovy", "4.0.0")
    moved = OneCoordinateIndex({ACTIVATION: groovy}, {groovy[:2]: ["4.0.0", "4.0.1"],
                                                      ("org.codehaus.groovy", "groovy"): ["3.0.8", "3.0.9"]})
    assert named(moved, "groovy-4.0.0.jar", "org.codehaus.groovy.runtime") == (groovy, False)
    # A groupId with no release before the version did not publish it: org.dom4j began at 2.0.0.
    mirror = ("org.example.mirror", "dom4j", "1.6.1")
    later = OneCoordinateIndex({ACTIVATION: mirror}, {mirror[:2]: ["1.6.1"], ("org.dom4j", "dom4j"): ["2.0.0", "2.1.3"]})
    assert named(later, "dom4j-1.6.1.jar", "org.dom4j.tree") == (mirror, False)
    # A file for the version under the groupId of the packages is another file than this one.
    taken = OneCoordinateIndex({ACTIVATION: GFW}, {**ACTIVATION_LINES, JAVAX_ACTIVATION[:2]: ["1.1", "1.1.1"]})
    assert named(taken, "activation-1.1.1.jar", "javax.activation") == (GFW, False)
    # Packages in no groupId's namespace, or in the indexed one's, prove nothing.
    index = OneCoordinateIndex({ACTIVATION: GFW}, ACTIVATION_LINES)
    assert named(index, "activation-1.1.1.jar", "com.example.mail") == (GFW, False)
    assert named(index, "activation-1.1.1.jar", None) == (GFW, False)
    own = OneCoordinateIndex({ACTIVATION: GFW}, {**ACTIVATION_LINES, ("one.gfw.activation", "activation"): ["1.0"]})
    assert named(own, "activation-1.1.1.jar", "one.gfw.activation") == (GFW, False)
    assert net.offline_misses == 0


BOUNCY = "b1" * 20
OLD_BOUNCY = ("bouncycastle", "bcprov-jdk14", "138")
BOUNCY_LINES = {OLD_BOUNCY[:2]: ["124", "136", "138", "139", "140"],
                ("org.bouncycastle", "bcprov-jdk14"): ["1.43", "1.44", "1.86"],
                ("org.codehaus.xfire", "bcprov-jdk14"): ["133"]}


def test_a_file_name_names_the_original_whose_version_the_index_has_no_file_for(tmp_path):
    net = quiet_net(tmp_path, offline=True)
    index = OneCoordinateIndex({BOUNCY: OLD_BOUNCY}, BOUNCY_LINES)
    hit = maven.lookup_hash(net, BOUNCY, "bcprov-jdk14-1.38.jar", index, package=lambda: "org.bouncycastle.crypto")
    assert (hit["coordinate"], hit["named_by"], hit["alternatives"]) == (
        ("org.bouncycastle", "bcprov-jdk14", "1.38"), "file name", [OLD_BOUNCY])
    # 1.38 is not a version of the 124-140 line, nor of the xfire one.
    alone = OneCoordinateIndex({BOUNCY: OLD_BOUNCY}, {k: v for k, v in BOUNCY_LINES.items() if k[0] != "org.bouncycastle"})
    assert maven.lookup_hash(net, BOUNCY, "bcprov-jdk14-1.38.jar", alone)["coordinate"] == OLD_BOUNCY
    # The file's own name for the indexed coordinate settles it.
    assert maven.lookup_hash(net, BOUNCY, "bcprov-jdk14-138.jar", index)["coordinate"] == OLD_BOUNCY
    # A name unrelated to the indexed artifact proves nothing, even one the index knows without that version.
    renamed = OneCoordinateIndex({BOUNCY: OLD_BOUNCY}, {**BOUNCY_LINES, ("org.example", "crypto"): ["1.37", "1.39"]})
    assert maven.lookup_hash(net, BOUNCY, "crypto-1.38.jar", renamed)["coordinate"] == OLD_BOUNCY
    # The longest artifactId the name can be read as comes first: log4j-1.2-api 2.17.1, not log4j 1.2-api-2.17.1.
    bridge, repackaged = "c7" * 20, ("org.example.repack", "log4j-1.2-api", "r5")
    lines = OneCoordinateIndex({bridge: repackaged}, {
        repackaged[:2]: ["r4", "r5"], ("org.apache.logging.log4j", "log4j-1.2-api"): ["2.17.0", "2.17.2"],
        ("log4j", "log4j"): ["1.1", "1.2.17"]})
    assert maven.lookup_hash(net, bridge, "log4j-1.2-api-2.17.1.jar", lines)["coordinate"] == (
        "org.apache.logging.log4j", "log4j-1.2-api", "2.17.1")
    # A version the line has a file for is another file.
    taken = OneCoordinateIndex({BOUNCY: OLD_BOUNCY}, {**BOUNCY_LINES, ("org.bouncycastle", "bcprov-jdk14"): ["1.38"]})
    assert maven.lookup_hash(net, BOUNCY, "bcprov-jdk14-1.38.jar", taken)["coordinate"] == OLD_BOUNCY
    assert net.offline_misses == 0


def test_the_groupid_a_file_name_is_given_is_the_package_s_then_the_indexed_one_then_the_longest_line(tmp_path):
    net = quiet_net(tmp_path, offline=True)
    servlet, mirror = "d4" * 20, ("org.example.dependencies.servlet", "servlet-api-2.5", "2.0")
    index = OneCoordinateIndex({servlet: mirror}, {
        mirror[:2]: ["2.0"], ("javax.servlet", "servlet-api"): ["3.0-alpha-1"],
        ("servletapi", "servlet-api"): ["2.2", "2.3", "2.4"], ("tomcat", "servlet-api"): ["5.5.12", "5.5.23"]})
    assert maven.lookup_hash(net, servlet, "servlet-api-2.5.jar", index, package=lambda: "javax.servlet.http")[
        "coordinate"] == ("javax.servlet", "servlet-api", "2.5")
    assert maven.lookup_hash(net, servlet, "servlet-api-2.5.jar", index)["coordinate"] == (
        "servletapi", "servlet-api", "2.5")
    annotations, older = "e5" * 20, ("com.google.code.findbugs", "jsr305", "2.0.3")
    index = OneCoordinateIndex({annotations: older}, {
        older[:2]: ["1.3.9", "2.0.3", "3.0.1", "3.0.2"], (older[0], "annotations"): ["2.0.3", "3.0.0", "3.0.1"],
        ("dev.example.jpms", "jsr305"): ["3.0.2-r1", "3.0.2-r2", "3.0.2-r4", "3.0.2-r5", "3.0.2-r6"]})
    assert maven.lookup_hash(net, annotations, "jsr305-3.0.0.jar", index, package=lambda: "javax.annotation")[
        "coordinate"] == ("com.google.code.findbugs", "jsr305", "3.0.0")
    # With no line around the version the file is the release that it is indexed as, and not one of a longer line.
    last = OneCoordinateIndex(index.entries, {**index.versions, older[:2]: ["1.3.9", "2.0.3"]})
    assert maven.lookup_hash(net, annotations, "jsr305-3.0.0.jar", last)["coordinate"] == older
    # Before the indexed groupId: the line whose releases come before and after the version.
    first = ("net.example.findbugs", "jsr305", "1.3.7")
    index = OneCoordinateIndex({annotations: first}, {
        first[:2]: ["1.3.2", "1.3.7"], older[:2]: ["1.3.9", "2.0.3", "3.0.1", "3.0.2"]})
    assert maven.lookup_hash(net, annotations, "jsr305-2.0.2.jar", index)["coordinate"] == (
        "com.google.code.findbugs", "jsr305", "2.0.2")
    # Of groupIds neither the package nor the index points to, the one that published the artifact longest.
    widget, carrier = "a8" * 20, ("org.example.bundle", "widget-2.5", "1")
    index = OneCoordinateIndex({widget: carrier}, {
        carrier[:2]: ["1"], ("aa", "widget"): ["1.0"], ("bb", "widget"): ["1.0", "2.0", "2.4"]})
    assert maven.lookup_hash(net, widget, "widget-2.5.jar", index)["coordinate"] == ("bb", "widget", "2.5")
    el, bundled = "f6" * 20, ("tomcat", "commons-el", "5.5.23")
    index = OneCoordinateIndex({el: bundled}, {bundled[:2]: ["5.5.23"], ("commons-el", "commons-el"): []})
    assert maven.lookup_hash(net, el, "commons-el-1.0.jar", index)["coordinate"] == ("commons-el", "commons-el", "1.0")
    # Releases that all come before the version say nothing for it: the line may have ended there.
    index = OneCoordinateIndex({el: bundled}, {bundled[:2]: ["5.5.23"], ("commons-el", "commons-el"): ["0.8", "0.9"]})
    assert maven.lookup_hash(net, el, "commons-el-1.0.jar", index)["coordinate"] == bundled


class SeveralCoordinateIndex(OneCoordinateIndex):
    """An index whose later additions file the same file under a second coordinate."""

    def coordinates_for_sha1(self, sha1):
        return list(self.entries.get(sha1, []))


def test_of_indexed_coordinates_that_fit_alike_the_line_that_went_on_publishing_names_the_file(tmp_path):
    shared, early, late = "b9" * 20, ("org.alpha", "lib", "1.0"), ("org.beta", "lib", "1.0")
    for listed in ([early, late], [late, early]):
        index = SeveralCoordinateIndex({shared: listed}, {early[:2]: ["1.0"], late[:2]: ["0.9", "1.0", "1.1", "2.0"]})
        hit = maven.lookup_hash(quiet_net(tmp_path, offline=True), shared, "lib-1.0.jar", index)
        assert (hit["coordinate"], hit["alternatives"]) == (late, [early])


def test_without_the_index_the_same_listing_in_any_order_gives_the_same_coordinates(tmp_path):
    listed = [NETBEANS, ("org.lucee", "commons-io", "2.6.0"), COMMONS_IO]
    for order, expected in ((listed, COMMONS_IO), (listed[::-1], COMMONS_IO)):
        net = Net(cache_dir=tmp_path / str(len(order)) / str(order[0]), sleep=lambda s: None,
                  transport=ScriptedTransport({"api.deps.dev": deps_dev_answer(*order)}))
        hit = maven.lookup_hash(net, REPUBLISHED, "io.jar")
        assert (hit["coordinate"], hit["licenses"], sorted(hit["alternatives"])) == (
            expected, ["Apache-2.0"], sorted(listed[:2]))
    moved = [OLD_BOUNCY, ("org.bouncycastle", "bcprov-jdk14", "1.38")]
    for order in (moved, moved[::-1]):
        net = Net(cache_dir=tmp_path / "bc" / order[0][0], sleep=lambda s: None,
                  transport=ScriptedTransport({"api.deps.dev": deps_dev_answer(*order)}))
        assert maven.lookup_hash(net, BOUNCY, "bc.jar", package=lambda: "org.bouncycastle.crypto")[
            "coordinate"] == moved[1]
        assert maven.lookup_hash(net, BOUNCY, "bc.jar")["coordinate"] == OLD_BOUNCY


def test_without_the_index_the_groupid_the_packages_are_in_then_the_alphabet_decide(tmp_path):
    # A longer groupId is a moved project as often as a republication: Oracle's is the longer one.
    oracle = [("com.oracle.ojdbc", "ojdbc8", "19.3.0.0"), ("com.oracle.database.jdbc", "ojdbc8", "19.3.0.0")]
    # Sharing org.example with the package is not being its groupId.
    bundled = [("org.example.bundles", "widget", "1.0"), ("org.example.widget", "widget", "1.0")]
    cases = ((oracle, "ojdbc8-19.3.0.0.jar", "oracle.jdbc", oracle[1]),
             (bundled, "widget-1.0.jar", "org.example.widget.core", bundled[1]),
             (bundled, "widget-1.0.jar", "org.example.other", bundled[0]))
    for number, (listed, filename, package, expected) in enumerate(cases):
        for order in (listed, listed[::-1]):
            net = Net(cache_dir=tmp_path / str(number) / order[0][0], sleep=lambda s: None,
                      transport=ScriptedTransport({"api.deps.dev": deps_dev_answer(*order)}))
            assert maven.lookup_hash(net, REPUBLISHED, filename, package=lambda: package)["coordinate"] == expected


def republished(old: bytes, new: bytes, validators: bool = True):
    """A file the server replaced since ``old`` was fetched; ``If-Range`` honoured, ranges served."""
    asked = []

    def open_(url, headers):
        asked.append(dict(headers))
        answer = {"ETag": '"new"'} if validators else {}
        span = headers.get("Range")
        if span and headers.get("If-Range", '"new"') == '"new"':
            start, _, end = span[len("bytes="):].partition("-")
            start, end = int(start), int(end) if end else len(new) - 1
            if start >= len(new):
                return 416, answer, io.BytesIO(b"")
            return 206, {**answer, "Content-Range": f"bytes {start}-{end}/{len(new)}"}, io.BytesIO(new[start:end + 1])
        return 200, {**answer, "Content-Length": str(len(new))}, io.BytesIO(new)
    return open_, asked


def test_a_beginning_left_by_an_earlier_sync_is_not_joined_to_a_file_republished_since(tmp_path):
    old, new = b"old " * 100, b"new!" * 300
    target = tmp_path / "feed.gz"
    target.write_bytes(old[:120])
    target.with_name("feed.gz.validator").write_text('"old"', "utf-8")
    open_, asked = republished(old, new)
    Fetcher(opener=open_, sleep=lambda s: None).download("https://x/f", target)
    assert asked[0] == {"Range": "bytes=120-", "If-Range": '"old"'}
    assert target.read_bytes() == new


def test_a_beginning_nothing_vouches_for_is_fetched_again(tmp_path):
    old, new = b"old " * 100, b"new!" * 300
    target = tmp_path / "feed.gz"
    target.write_bytes(old)
    open_, asked = republished(old, new)
    Fetcher(opener=open_, sleep=lambda s: None).download("https://x/f", target)
    assert "Range" not in asked[0]
    assert target.read_bytes() == new


def test_a_download_notes_what_the_server_called_the_file_for_the_next_sync(tmp_path):
    data = bytes(range(256)) * 8
    target = tmp_path / "file"

    def dropping(url, headers):
        return 200, {"Content-Length": str(len(data)), "ETag": '"v1"'}, Dropping(data[:1000])
    with pytest.raises(SyncError):
        Fetcher(opener=dropping, retries=1, sleep=lambda s: None).download("https://x/f", target)
    assert target.with_name("file.validator").read_text("utf-8") == '"v1"'
    sent = []

    def resuming(url, headers):
        sent.append(dict(headers))
        start = int(headers["Range"][len("bytes="):-1])
        return 206, {"Content-Range": f"bytes {start}-{len(data) - 1}/{len(data)}"}, io.BytesIO(data[start:])
    Fetcher(opener=resuming, sleep=lambda s: None).download("https://x/f", target)
    assert sent[0]["If-Range"] == '"v1"' and target.read_bytes() == data


def nvd_feed(count):
    return gzip.compress(json.dumps({"vulnerabilities": [
        {"cve": {"id": f"CVE-2026-{i:04d}", "lastModified": "2026-12-01T00:00:00.000", "vulnStatus": "Analyzed"}}
        for i in range(count)]}).encode())


def test_an_nvd_feed_left_damaged_by_an_earlier_sync_is_downloaded_again(tmp_path):
    from binwitness import nvd, progress
    old, new = nvd_feed(5), nvd_feed(60)
    feed, asked = republished(old, new, validators=False)

    def open_(url, headers):
        if url.endswith(".meta"):
            return 200, {}, io.BytesIO(f"sha256:{hashlib.sha256(gzip.decompress(new)).hexdigest()}\n".encode())
        return feed(url, headers)
    db = LocalDb(tmp_path)
    scratch = db._scratch()
    # As 1.2.0 left it: the new feed's end joined to the old feed.
    (scratch / "nvdcve-2.0-modified.json.gz").write_bytes(old + new[len(old):])
    with closing(sqlite3.connect(tmp_path / "x.sqlite")) as connection:
        connection.executescript(nvd.SCHEMA)
        db._nvd_feed(connection, "nvdcve-2.0-modified", Fetcher(opener=open_, sleep=lambda s: None),
                     progress.Lines(lambda message: None), replace=True)
    assert (scratch / "nvdcve-2.0-modified.json.gz").read_bytes() == new


def test_an_interrupted_indexing_of_cve_ids_is_done_again(tmp_path, monkeypatch):
    import zlib
    from binwitness import nvd
    db = LocalDb(tmp_path)
    with closing(sqlite3.connect(db.path("osv-maven"))) as connection, connection:
        connection.executescript("CREATE TABLE records(id TEXT PRIMARY KEY, modified TEXT, withdrawn INTEGER, body BLOB)")
        connection.execute("INSERT INTO records VALUES ('GHSA-1', '2026-01-01T00:00:00Z', 0, ?)",
                           (zlib.compress(json.dumps({"id": "GHSA-1", "aliases": ["CVE-2020-1"]}).encode()),))
    db.state["osv-maven"] = {"data_as_of": "2026-01-01T00:00:00Z"}
    reading = nvd.cve_ids

    def interrupted(record):
        raise KeyboardInterrupt
    monkeypatch.setattr(nvd, "cve_ids", interrupted)
    with pytest.raises(KeyboardInterrupt):
        db._osv_cve_index("osv-maven", lambda message: None)
    assert db.cve_index_missing("osv-maven")
    monkeypatch.setattr(nvd, "cve_ids", reading)
    db._osv_cve_index("osv-maven", lambda message: None)
    assert db.cve_index_missing("osv-maven") is None
    with closing(sqlite3.connect(db.path("osv-maven"))) as connection:
        assert connection.execute("SELECT cve, id FROM cves").fetchall() == [("CVE-2020-1", "GHSA-1")]


def test_a_state_file_that_cannot_be_read_is_said(tmp_path, capsys):
    (tmp_path / "state.json").write_text('{"osv-maven": {"data_as', "utf-8")
    assert LocalDb.open(tmp_path) is None
    assert "state.json cannot be read" in capsys.readouterr().err
    assert LocalDb.open(tmp_path / "absent") is None
    assert capsys.readouterr().err == ""


def test_a_file_name_alone_does_not_make_coordinates_no_repository_has(tmp_path):
    net = quiet_net(tmp_path)
    # ecj-4.18.jar is org.eclipse.jdt:ecj 3.24.0; the other groupId stopped at 4.6.1 and never had a 4.18.
    ecj = ("org.eclipse.jdt", "ecj", "3.24.0")
    index = OneCoordinateIndex({REPUBLISHED: ecj}, {
        ecj[:2]: ["3.23.0", "3.24.0", "3.25.0"], ("org.eclipse.jdt.core.compiler", "ecj"): ["4.2.1", "4.4.2", "4.6.1"]})
    hit = maven.lookup_hash(net, REPUBLISHED, "ecj-4.18.jar", index)
    assert (hit["coordinate"], "named_by" in hit) == (ecj, False)
    # A module another groupId republishes, whose own groupId began publishing it only later.
    module = ("org.codelibs.elasticsearch.lib", "dissect", "7.10.2")
    index = OneCoordinateIndex({REPUBLISHED: module}, {
        module[:2]: ["7.10.2"], ("org.elasticsearch", "elasticsearch-dissect"): ["7.11.0", "7.12.0"]})
    hit = maven.lookup_hash(net, REPUBLISHED, "elasticsearch-dissect-7.10.2.jar", index)
    assert (hit["coordinate"], "named_by" in hit) == (module, False)
    # Releases before and after it say the release exists and the index only lacks its file.
    index = OneCoordinateIndex({REPUBLISHED: module}, {
        module[:2]: ["7.10.2"], ("org.elasticsearch", "elasticsearch-dissect"): ["7.9.0", "7.11.0"]})
    hit = maven.lookup_hash(net, REPUBLISHED, "elasticsearch-dissect-7.10.2.jar", index)
    assert (hit["coordinate"], hit["named_by"]) == (("org.elasticsearch", "elasticsearch-dissect", "7.10.2"),
                                                    "file name")
    # So does a republisher that named its artifact after the very file.
    mirror = ("org.netbeans.external", "asm-7.2", "RELEASE113")
    index = OneCoordinateIndex({REPUBLISHED: mirror}, {mirror[:2]: ["RELEASE113"], ("org.ow2.asm", "asm"): ["9.0"]})
    hit = maven.lookup_hash(net, REPUBLISHED, "asm-7.2.jar", index)
    assert (hit["coordinate"], hit["named_by"]) == (("org.ow2.asm", "asm", "7.2"), "file name")


def test_a_version_only_the_file_name_makes_up_is_not_taken_for_a_release(tmp_path):
    beans = ("org.springframework", "spring-beans", "5.3.17")
    index = OneCoordinateIndex({REPUBLISHED: beans}, {beans[:2]: ["5.3.16", "5.3.17", "5.3.18", "5.3.19", "6.0.0-M1"]})
    for name in ("spring-beans-5.3.18-custom.jar", "spring-beans-5.3.18.acme1.jar", "org.springframework.spring-beans-5.3.18-custom.jar"):
        hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, name, index)
        assert (hit["coordinate"], "named_by" in hit) == (beans, False)


@pytest.mark.parametrize("indexed, versions, name", [
    # Numbers like the project's own, before, between and after its releases.
    (("com.h2database", "h2", "1.4.200"), ["1.4.199", "1.4.200", "2.2.224"], "h2-2.2.999.jar"),
    (("com.h2database", "h2", "1.4.200"), ["1.4.199", "1.4.200", "2.2.224"], "h2-2.1.50.jar"),
    (("com.h2database", "h2", "1.4.200"), ["1.4.200"], "h2-1.4.100.jar"),
    # Only the suffix is gone.
    (("com.google.guava", "guava", "30.1.1-jre"), ["30.1-jre", "30.1.1-jre", "32.0.0-jre"], "guava-30.1.1.jar"),
    (("org.springframework", "spring-core", "5.2.9.RELEASE"), ["5.2.9.RELEASE", "5.3.0"], "spring-core-5.2.9.jar")])
def test_a_renamed_jar_stays_the_release_that_its_content_is(tmp_path, indexed, versions, name):
    index = OneCoordinateIndex({REPUBLISHED: indexed}, {indexed[:2]: versions, (indexed[0], "more"): versions})
    hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, name, index)
    assert (hit["coordinate"], "named_by" in hit) == (indexed, False)


def test_a_release_that_did_not_change_a_jar_is_the_one_its_file_name_says(tmp_path):
    """google-extensions 0.6 and 0.7.1 are one file, of which the index has the first alone."""
    indexed, sibling = ("com.google.flogger", "google-extensions", "0.6"), ("com.google.flogger", "flogger")
    versions = {indexed[:2]: ["0.1", "0.6", "0.8"], sibling: ["0.6", "0.7", "0.7.1", "0.8"]}

    def named(filename, **more):
        index = OneCoordinateIndex({REPUBLISHED: indexed}, {**versions, **more})
        hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, filename, index)
        return hit["coordinate"][2], hit.get("named_by"), hit["alternatives"]
    assert named("google-extensions-0.7.1.jar") == ("0.7.1", "file name", [indexed])
    # Nothing else of the groupId was ever released as that: whoever renamed the file made it up.
    assert named("google-extensions-0.7.9.jar") == ("0.6", None, [])
    # Nor does a module that is numbered in its own way (log4j-api-scala 11.0) tell of this one.
    for version in ("11.0", "0.0.1"):
        index = OneCoordinateIndex({REPUBLISHED: indexed}, {**versions, sibling: ["0.6", version]})
        assert maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, f"google-extensions-{version}.jar", index)["coordinate"] == indexed
    # A project's other groupId is no evidence.
    index = OneCoordinateIndex({REPUBLISHED: indexed}, {indexed[:2]: ["0.1", "0.6", "0.8"], ("org.other", "flogger"): ["0.7.1"]})
    assert maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, "google-extensions-0.7.1.jar", index)["coordinate"] == indexed


def test_a_module_s_other_name_in_its_pom_properties_is_no_original(tmp_path):
    """byteman 4.0.20 declares byteman-agent, which that release did not publish."""
    byteman = ("org.jboss.byteman", "byteman", "4.0.20")
    index = OneCoordinateIndex({REPUBLISHED: byteman}, {
        byteman[:2]: ["4.0.19", "4.0.20"], ("org.jboss.byteman", "byteman-agent"): ["1.5.0", "1.6.0"]})
    hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, "org.jboss.byteman.byteman-4.0.20.jar", index,
                            ("org.jboss.byteman", "byteman-agent", "4.0.20"))
    assert (hit["coordinate"], "named_by" in hit) == (byteman, False)


def test_a_file_named_with_its_groupid_is_the_original_it_names(tmp_path):
    hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, "commons-io.commons-io-2.6.jar", INDEX)
    assert (hit["coordinate"], hit["named_by"]) == (COMMONS_IO, "file name")
    # The groupId in the name is the indexed one: a project that moved, whose packages kept the old name.
    moved = ("com.github.java-json-tools", "btf", "1.3")
    index = OneCoordinateIndex({REPUBLISHED: moved}, {moved[:2]: ["1.3"], ("com.github.fge", "btf"): ["1.0", "1.1", "1.2"]})
    hit = maven.lookup_hash(quiet_net(tmp_path), REPUBLISHED, "com.github.java-json-tools.btf-1.3.jar", index,
                            package=lambda: "com.github.fge.btf")
    assert (hit["coordinate"], "named_by" in hit) == (moved, False)
    # Online, of several coordinates the one the whole name spells.
    listed = [("org.lucee", "commons-io", "2.6"), COMMONS_IO]
    net = Net(cache_dir=tmp_path / "online", transport=ScriptedTransport({"hash.value=": deps_dev_answer(*listed)}),
              sleep=lambda s: None)
    assert maven.lookup_hash(net, REPUBLISHED, "commons-io.commons-io-2.6.jar")["coordinate"] == COMMONS_IO


def test_a_jar_named_with_its_groupid_and_a_longer_version_is_not_the_shorter_ones():
    named = ("com.mirror", "foo", "1.0")
    assert own_stem("com.mirror.foo-1.0.1", named) == "com.mirror.foo-1.0.1"
    assert [own_stem(f"com.mirror.foo-1.0{more}", named) for more in ("", "-linux")] == ["foo-1.0", "foo-1.0-linux"]


def test_the_published_file_of_a_jar_named_with_its_groupid(tmp_path):
    transport = ScriptedTransport({"/org/example/lib/1.0/lib-1.0-linux.jar.sha1": b"a1" * 20})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    status = maven.published_status(net, ("org.example", "lib", "1.0"), "org.example.lib-1.0-linux.jar", "a1" * 20)
    assert status == ("identical", maven.CENTRAL)


@pytest.mark.parametrize("coordinate", [
    ("g", "a", "1.0 x"), ("g", "a", "1.0\n"), ("g", "a b", "1.0"), ("g", "a", "1.0?x=1#y"), ("g/../..", "..", ".."),
    ("g", "a", "1.0\x7f中"),
])
def test_coordinates_a_jar_makes_up_are_asked_for_as_they_are_or_not_at_all(tmp_path, coordinate):
    asked = []

    def transport(method, url, body, headers):
        asked.append(url)
        return 404, b"", {}
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    status, _ = maven.published_status(net, coordinate, "a-1.0.jar", "ab" * 20)
    assert status == "not-on-central"
    for url in asked:
        path = url[len(maven.CENTRAL):]
        assert url.startswith(maven.CENTRAL + "/") and "/../" not in path and "/./" not in path
        assert not set(path) & set(" \n?#\x7f") and path.isascii()


@pytest.mark.parametrize("span", ["bytes */2", "bytes */8", "bytes 0-2/3", "", "bytes */3"])
def test_resume_requires_matching_total_on_416(tmp_path, span):
    target = tmp_path / "feed.gz"
    target.write_bytes(b"old")
    note = tmp_path / "feed.gz.validator"
    note.write_text('"old"', "utf-8")
    requests = []

    def opener(url, headers):
        requests.append(headers)
        if len(requests) == 1:
            return 416, {"content-range": span} if span else {}, io.BytesIO()
        assert not target.exists() and not note.exists()
        return 200, {"ETag": '"new"'}, io.BytesIO(b"new data")

    Fetcher(opener=opener, retries=1).download("https://example.test/feed.gz", target)
    resumed = {"Range": "bytes=3-", "If-Range": '"old"'}
    if span == "bytes */3":
        assert requests == [resumed] and target.read_bytes() == b"old"
    else:
        assert requests == [resumed, {}] and target.read_bytes() == b"new data"
        assert note.read_text("utf-8") == '"new"'
