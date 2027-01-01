# Local datasets

[README](../README.md) · **English** · [简体中文](zh-CN/datasets.md)

Without any setup, binwitness asks online services and caches every answer, so the cache holds exactly what
your scans needed. You can also keep whole datasets on disk:

```
binwitness db sync osv-maven kev      # some datasets
binwitness db sync all                # all of them
binwitness db sync                    # update the installed ones
binwitness db status                  # what is installed, how old, how large, what the next sync does
binwitness db remove osv-npm
```

| Dataset | Content | Size |
|---|---|---|
| `osv-maven` | OSV advisories for Maven packages | 10 MB download, 13 MB on disk |
| `osv-npm` | OSV advisories for npm packages, including malicious-package reports | 210 MB download, 250 MB on disk |
| `osv-pypi` | OSV advisories for Python packages, including malicious-package reports | 40 MB download, 48 MB on disk |
| `kev` | CISA Known Exploited Vulnerabilities catalog | 2 MB |
| `maven-hashes` | SHA-1s of the jars on Maven Central ([Trivy java-db](https://github.com/aquasecurity/trivy-java-db), then the additions to Central's own index) | 1 GB download, 1.5 GB on disk; then 10-50 MB every week or two, and [for now](#maven-central-hash-index) the 1 GB again every month or so |
| `nvd` | NVD CVE records that name an application (CPE), for [candidates](candidates.md) | 235 MB download, 225 MB on disk; then 15 MB a day |
| `cvelist` | CVE records as their CNAs published them ([cvelistV5](https://github.com/CVEProject/cvelistV5)), for [candidates NVD has given no CPE yet](candidates.md#before-nvd-the-cnas-records); needs `osv-maven` | 650 MB download, 130 MB on disk; then about 5 MB a day |
| `spring` | The Spring projects' security advisories ([spring.io](https://spring.io/security)), for the modules and versions each names, for [candidates](candidates.md) | 260 kB download, 140 kB on disk |
| `fixes` | The classes changed by the GitHub commits that CVE records and OSV's advisories cite as their fix, or that Apache Tomcat's security pages list, for [candidates](candidates.md) and [reachability](reachability.md#which-commits-are-read); needs `nvd` and `osv-maven`, and `cvelist` for the commits the CNAs' records cite | about 6,200 commits from github.com, half an hour or more the first time: 70-120 MB download, 2.9 MB on disk |

Groups: `vulns` (the three OSV datasets and `kev`), `java` (`osv-maven`, `kev`, `maven-hashes`), `all` (these,
`nvd`, `cvelist`, `spring` and `fixes`). Datasets live in `~/.cache/binwitness/datasets` (`--db-dir`, or
`$BINWITNESS_DB`).

## Choosing where lookups are answered

`scan --lookup` chooses how the datasets are used:

| Mode | Behaviour |
|---|---|
| `auto` (default) | installed datasets first; online services for the rest and for what the datasets do not cover. Without datasets, this is the same as `online` |
| `local` | no network at all: installed datasets, then the response cache. Same as `--offline` |
| `online` | ignore installed datasets, except to tell [which Maven names are public](network.md#maven-names-that-are-not-known-to-be-public). With `--offline`, replays an earlier online scan from the cache exactly |

### What still needs the network

The datasets cover jar identification by hash, vulnerability matching and the KEV flag. Some lookups still
need the network or a cached answer from an earlier online scan: the checksum Maven Central publishes for a
jar the hash index does not list, licenses that the artifact itself does not state, the entry-by-entry
comparison of rebuilt jars with their published originals, `--class-search`, and vendored JavaScript files.
Licenses and dependencies can be [looked up on another machine](network.md#machines-without-internet-access).

In `local` mode, what is neither in a dataset nor in the cache is left out and counted in a warning; a jar
that stays unidentified for that reason says so, since an online scan may identify it.

### How the index names a jar

With the hash index installed, a jar it lists is named from the jar and the index alone, never from deps.dev
or the cache, so a `local` scan names a jar the same way whatever the cache holds, and `auto` names it as
`local` does.

A jar the index does not list is looked up on deps.dev, which lists every coordinate of a file but leaves out
classifier jars (`json-lib-2.4-jdk15.jar`), then on Maven Central search.

The names in `maven-hashes` and `osv-maven` are public ones, so what an online lookup [may send](network.md#maven-names-that-are-not-known-to-be-public) grows with each sync of them.
They are read for this with `--lookup online` too.

Where the index lists only a republication and the jar carries no clue to the original that the index bears
out, a `local` and an `online` scan can still differ in a component's name: an `online` scan does not read the
index to identify jars, and deps.dev lists the other coordinates.

### Data age in the result

Every response of an online service is cached with its fetch time, and the result records the oldest and
newest data used from each source.

The result records which local datasets were read and how current they were (`data_sources.local`), also in an
`online` scan, whose candidates come from them; where the findings came from is `options.lookup`. Datasets
last synced more than seven days ago produce a warning, one line for all of them.

## How updates work

Updates are incremental where the publisher allows it.

### OSV, KEV and Spring

OSV keeps a list of records by modification time, so an update fetches only the records changed since the
previous one. If more than 5,000 records have changed, or the last full download is a month old, the archive
is downloaded again instead; that also drops records deleted upstream.

The KEV catalog and the Spring advisories are small and fetched whole; spring.io amends advisories without
dating the change, so the Spring copy is replaced whenever its content differs.

### Fix commits

A `fixes` sync fetches a commit again if what it kept of it is malformed, or if a version before 1.3.0 read it
(those read paths git quotes wrong).

Of the commits 1.3.0 to 1.3.2 read, 1.3.3 fetches again only those where it counted a file as main code under
a `src/main` directory it no longer counts, such as `resources` or `webapp`. A nested `src/main/<source
directory>/` takes precedence over a top-level `java/` tree. The Ant layout applies only to paths without a
`src` directory. Old matches under `java/` are corrected when read from the dataset or diff cache, even
offline, without a new download.

A commit that could not be read (not found, too large) is not fetched again.

The commits of CVEs that OSV already gives to a package are in it since 1.10.1: those that OSV's advisory or NVD's record cites and that
Tomcat's pages list. A scan with `--offline` or `--lookup local` finds the classes that a fix changed only in this dataset. Pull requests are not in
it; an online scan fetches them.

The commits the CNAs' records cite are read only when `cvelist` is installed: sync it before `fixes` (`all`
does). A sync that brings new records of `osv-maven`, `nvd` or `cvelist` without syncing `fixes` says how many
commits they cite that `fixes` has not read.

GitHub limits what one address may fetch: the commits are read a few at a time, and when GitHub stops
answering, the sync keeps what it has and the next one goes on from there. The Tomcat security pages are read
whole at each sync.

### NVD

NVD publishes one feed per year and a feed of the records modified in the last eight days. The first sync
reads every yearly feed; later ones read only the modified feed, as long as the copy is less than seven days
old, and skip it when its digest has not changed. An older copy is built again from the yearly feeds. Each
feed is checked against the SHA-256 that NVD publishes next to it.

A copy stored by version 0.4.3 or earlier lacks the tags NVD gives the fix commits, and is downloaded again in
full at the next sync (about 235 MB); the copy held stays in use until that is done, and whenever there is no
connection.

### cvelist

The CVE Program publishes cvelistV5 as a snapshot of every record each midnight, the changes of each day, and
those of each hour since midnight. The first sync of `cvelist` downloads the latest snapshot (about 650 MB)
and the hour's changes; later ones apply the changes of each day the copy lacks (about 5 MB a day) and the
latest hour's. The daily changes are kept for at least seven weeks: a copy more than 40 days behind, or one
that lacks a day no longer published, is downloaded again.

Of about 400,000 records, the text is kept only of those that may reach a Maven package (about 39,000): those
OSV attributes, those that name a Maven package or a CPE, those that name a product a CVE OSV attributes
names, and those a vendor's advisory names. Of the others, the id, the CNA, the dates and the product names
are kept. When OSV's attributions make a product known later, the texts of its records are fetched one by one
from the repository, at most 1,000 at each sync; `db status` says how many are still to fetch.

A sync reads the repository's feed of releases first, and does nothing more when the copy is at the latest one
and OSV's attributions have not changed since.

### Maven Central hash index

The hash index starts from Trivy's java-db, which is rebuilt every day as one 1 GB file with no incremental
form. After that, each sync applies the additions that Maven Central publishes to its own index every week or
two (10-50 MB each; Central lists several months of them), so the copy stays current without the 1 GB. The
base itself is downloaded again every 180 days (`--hashes-every DAYS`), or with `--full`.

Since November 2026 Central's additions name the new jars and leave out their SHA-1. From them a sync learns which
names and versions are public, and not how to recognise the jars. Trivy's base has the SHA-1s of these jars, so
while the additions lack them, a sync downloads the base again once the hashes end more than 30 days ago, unless you
give `--hashes-every`. Additions that have SHA-1s again do not bring those that were left out; a new base does, and after
that it is every 180 days again.

Trivy's base leaves out most jars of tests, sources and javadoc (`-tests`, `-test-fixtures`, `-sources`, …), whenever
they were published. It has one name for each SHA-1: a file that was published under several names, such as an empty
placeholder jar, is reported under one of them.

The date of the dataset, in `db status` and in a result, is the day up to which no other SHA-1s are missing. A jar that was
published later and that a `local` scan cannot identify is counted in a warning with that day; `binwitness db sync
maven-hashes --full` before the scan, or an online scan, can tell what it is. Versions before 1.22.1 gave the date of
the last addition, whether or not it had SHA-1s. A copy that one of them synced is set right at the next sync, which
downloads the base again if its hashes end more than 30 days ago.

If Central restarts its index, or the copy is older than the additions it still lists, the sync stops and asks
for `--full` instead of starting a 1 GB download on its own before the base is due.

Maven Central limits how much of its index one address may download. A sync therefore looks for new additions
at most once a week, and saves its progress after each one it applies. If Central answers that the limit is
reached (HTTP 429), the sync stops at once and says when to try again: retrying earlier only extends the
block.

### Downloads

A large file (the OSV archives, the cvelist snapshot, the hash base) is fetched in pieces of 8 MB over four
connections when its server sends ranges: one connection is often held far below what the line gives, and a
slow one then holds up a piece, not the file. Once no piece is left to start, a free connection fetches the
rest of a piece going at under half the typical speed a second time, and the piece is taken from whichever
fetch finishes first; the bytes fetched twice stay within one piece.

On a terminal a bar shows how far the download is, its speed and the time left, and the same line tells how far the
index made from it is. Written to a file, a pipe or a CI log, there is a plain line at every tenth instead.

A dropped connection resumes where it stopped, and a sync that gives up resumes on the next run, unless the
file has changed in between. After HTTP 416 on a resumed download, binwitness starts over unless the total
size in `Content-Range` matches the local file size.

If a sync fails, the copy already installed is kept. Only one `db sync` or `db remove` runs on a directory at
a time; a second one is refused rather than left waiting behind a download that can take an hour on a slow
line.

## Sources and terms

Each dataset is downloaded by your machine directly from its publisher, under the publisher's terms: OSV from
Google's public bucket (each record carries the license of the database it comes from), the hash index from
Aqua Security's `trivy-java-db` image on ghcr.io and from Maven Central's index, the KEV catalog from CISA,
the CVE records from NVD's data feeds and the CVE Program's cvelistV5 repository on GitHub, the Spring
advisories from spring.io, the fix commits from github.com and Tomcat's security pages from tomcat.apache.org.

binwitness uses NVD data but is not endorsed or certified by the NVD.
