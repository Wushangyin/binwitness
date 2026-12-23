# binwitness

**English** · [简体中文](https://github.com/Wushangyin/binwitness/blob/main/README.zh-CN.md)

Software composition analysis for **what was actually delivered**: jars, wars, `docker save` images, zip
bundles, front-end builds and Python environments, nested to any depth. Every component in the result carries the evidence it
was identified by, so each line of a report can be defended. For each vulnerable component it names the
nearest published release outside the package's advisories. CVEs that no advisory attributes to a package
are listed apart, as [candidates](#nvd-candidates) for review. binwitness also [compares two
scans](#comparing-two-scans) of a delivery for a retest, checks another scanner's findings against public
advisory data and classifies each disagreement, and an [MCP server](#mcp-server) lets an AI assistant run
scans and read their results.

```
$ binwitness scan release.zip -o out
walked 1 input(s): 5 distinct jars, 0 npm package entries, 0 distinct scripts
identified jars: 5 of 5
vulnerabilities: 133 distinct across 22 components
candidates: 2 NVD records not attributed to a package, for 22 components with a learned CPE
upgrade advice: upgrade 22
components   34  (maven 34; exact 5, declared 29)
jars         5 distinct: third-party 5
vulns        133 distinct: critical 12, high 73, medium 46, low 2, known exploited 2
  critical CVE-2021-44228       org.apache.logging.log4j:log4j-core 2.14.1, upgrade to 2.25.4 KEV
  critical CVE-2021-45046       org.apache.logging.log4j:log4j-core 2.14.1, upgrade to 2.25.4 KEV
  critical CVE-2015-7501        commons-collections:commons-collections 3.2.1, upgrade to 3.2.2
  critical CVE-2019-16942       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2019-16943       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2019-17531       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2019-20330       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2020-8840        com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2020-9546        com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2020-9547        com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  ... 75 more, and medium 46, low 2 not listed here (vulnerabilities.csv)
reachable    of 135 finding-component pairs: potential path 0, no path found 0, not analysed 135 (100%): no application code 135
             classes, not methods; a path is not proof of exploitability, and no path found is not proof of safety (README: Reachability)
upgrades     upgrade on the same line 22; 2 advisories name a fixed version that is not published
candidates   2 NVD records not attributed to a package in the local OSV data, not counted above; leads for manual review: high 1, medium 1, disputed 1 (candidates.csv)
             looked for in 22 components whose CPE could be learned; 12 without one were not checked; NVD has given no CPE yet to 74,887 records (local nvd of 2026-10-29, osv-maven of 2026-10-28, osv-npm of 2026-10-29)
             3 component pairs, flagged for review: none; 16 pairs left out: the record names another module; 2 CPE links refused: NVD's versions never meet OSV's
licenses     permissive 34
```

`release.zip` here holds five jars downloaded from Maven Central: log4j-core 2.14.1, jackson-databind 2.9.10,
commons-collections 3.2.1, mybatis 3.4.6 and netty-all 4.1.54.Final. The scan finds 34 components in them:
the 27 modules bundled in netty-all, plus ognl and javassist, which are shaded into mybatis. None of the
advisories filed against `netty-all` itself affects 4.1.54; its modules carry 71. The summary names the worst
findings first (malicious, known exploited, critical, high); `vulnerabilities.csv` has all of them. A finding
that affects development dependencies alone is marked `[dev only]` and comes after the others of its severity;
it is counted like any other, and `--fail-on` heeds it unless `--fail-on-ignore-dev` is given. Each
comes with the nearest published release outside every advisory of its package: jackson-databind 2.18.11, not
the 2.9.10.1 that fixes the first of its findings, since dozens of later advisories cover 2.9.10.1 too (see
[Upgrade advice](#upgrade-advice)). The jars are libraries only: there is no application code to search
from, so the [reachability](#reachability) of each finding is not analysed, and the summary says so. The
two candidates are NVD records that no advisory attributes to a
package; they need the local `nvd` dataset, and without it the summary says they were not checked (see [NVD
candidates](#nvd-candidates)). (Counts are from October 2026 data; they grow as advisories are published.)

## Why another SCA tool

Trivy, Syft/Grype and OSV-Scanner identify jars and report vulnerabilities well. binwitness is built for
the reviewer who receives a delivery from someone else and has to sign off on the result:

- **Evidence, not guesses.** A component is identified because the file is byte-identical to a published
  artifact (`exact`), because every entry in it matches a published artifact entry by entry (`content`), or
  because the artifact declares its own coordinates (`declared`). File names are never turned into
  coordinates. Anything else is listed as unidentified, with the hints it carries.
- **Rebuilt jars are told apart from modified ones.** Fat-jar builds often re-zip their dependencies:
  directories dropped, manifest rewritten, timestamps changed. The file hash no longer matches, but the
  code is the same. binwitness reads the central directory of the published jar (a ranged request for its
  last few kilobytes) and compares every entry's CRC-32 and size. If only the manifest, the jar index,
  signatures or the Maven build metadata under `META-INF/maven` differ, the jar is `repackaged`. If classes or resources differ, it is `differs`, and the
  changed, added and removed entries are listed. A jar packed inside another jar that is itself identical
  to its release is `inside-published`. Upstream put it there.
- **Bundled code is unpacked.** Fat jars (`BOOT-INF/lib`, `WEB-INF/lib`), shaded jars (embedded
  `pom.properties`) and all-in-one artifacts such as `netty-all` are expanded into their modules.
  Advisories are filed against the modules, so scanning `netty-all` by its own name misses them.
- **Other scanners' findings can be checked.** `binwitness crosscheck` takes another tool's result and,
  for every finding binwitness did not reproduce, looks up the advisory in GitHub's reviewed database. The
  finding is then classified as a real miss, attributed to another module of the same project, attributed
  to a different package, out of the affected version range, or recorded upstream without any package.
  Tools that match by product name (CPE) attach an advisory to every module of a product. This command
  shows how much of a report is noise of that kind.
- **Unattributed CVEs are leads, not findings.** Some CVEs are never attributed to a package: GitHub
  leaves them unreviewed, or has no record. NVD names them by product (CPE). binwitness learns which CPE
  stands for a package from the CVEs OSV does attribute to it, never from names, and lists NVD's other
  records for that CPE as [candidates](#nvd-candidates), kept to the module a record names. Before NVD
  has given a record a CPE, the record as the CNA published it is read the same way
  ([cvelist](#before-nvd-the-cnas-records)). Candidates are kept out of the findings and their counts.
- **Upgrade targets are checked, not copied.** An advisory's "fixed in" names the first fix of one
  flaw. binwitness reads every advisory of the package and the versions actually published, and proposes
  the nearest release outside all of them. A fixed version that an advisory names but nobody published
  is reported as such, never proposed.
- **Reachability is evidence, not a filter.** For Java, each finding says whether the application's own
  classes can reach the classes its fix changed or its advisory names, with the chain and the evidence of
  each step (bytecode, or a class name), or why it was not analysed. No finding is removed, downgraded or
  left out of a count for it, and "no path found" is never presented as "not exploitable". See
  [Reachability](#reachability).
- **Results state their data age.** Every response is cached with its fetch time, and the result records
  the oldest and newest data used from each source. `--offline` replays a scan from the cache on a
  machine without internet access.
- **Online, local, or both.** Advisory databases and Maven Central's hash index can be kept on disk and
  updated incrementally, so that scans identify jars and match advisories without sending anything.
  How much to keep is up to you; see [Local datasets](#local-datasets).
- **No dependencies.** binwitness uses only the Python standard library (3.10+). The optional MCP server
  needs the MCP SDK.

## Install

```
pipx install binwitness
# with the MCP server
pipx install "binwitness[mcp]"
# or the latest commit
pipx install git+https://github.com/Wushangyin/binwitness
# or, from a checkout
pip install .
```

To open rar and 7z archives, `unrar`, `7z` or `bsdtar` must be on `PATH`, or passed with `--unpacker`.
A Java EE resource adapter (`.rar`) is a zip and needs none of them.

## Scanning

```
binwitness scan INPUT... -o OUTDIR [options]
```

Input names and locations use the shortest distinguishing path suffix, such as `a/app.war` and
`b/app.war`. The name of the current directory stands for `.`. ZIP entry paths use `/` on every platform.

| Option | Purpose |
|---|---|
| `--first-party-group com.acme` | Maven groupId prefix of your own code, matched on whole dot-separated segments. Both `io.net` and `io.net.` match `io.net` and `io.net.app`, excluding `io.netty`. Repeatable. Not looked up, listed separately. |
| `--first-party-jar acme-` | jar file-name prefix of your own code. Repeatable. Any name of the same jar can match. |
| `--first-party-npm @acme/` | npm name prefix of your own packages. Repeatable. |
| `--exclude GLOB` | skip locations, e.g. `*!/<registry/unrelated:*>` for one image of a multi-image tarball. A directory every file under which the pattern skips (`*/target/*`) is not walked at all |
| `--class-search` | identify rebuilt jars that carry no coordinates (see below). Sends one class name per such jar to Maven Central, and asks for the coordinates its name suggests |
| `--maven-repo URL` | another Maven repository that publishes releases Maven Central does not have: milestones, a vendor's or your company's own. Checked after Central, in the order given, for checksums, jar directories and POM licenses. Repeatable |
| `--no-js` / `--no-licenses` / `--no-vulns` | do not look up vendored JavaScript files / licenses / vulnerabilities |
| `--no-upgrades` | do not work out [upgrade advice](#upgrade-advice) (saves the advisory and version-list lookups of each vulnerable package) |
| `--no-reachability` | do not search the findings' [reachability](#reachability): every Java pair is annotated `not_analysed` (`turned_off`), class files are not parsed and no fix commit is fetched |
| `--keep-code` | keep a local code store (`<out>/code/`) alongside the scan result for MCP code inspection (classes, application configuration resources, index and deterministic masking map; cannot be combined with `--no-reachability`) |
| `--fail-on high` | exit with status 3 if anything at or above that severity is found, and with 4 if nothing is but the scan could not check everything (failed or offline lookups) or found nothing to check (for CI) |
| `--fail-on-ignore-dev` | with `--fail-on`: do not count findings that affect development dependencies alone. They stay in every output, marked. A malicious package counts wherever it is: it runs when it is installed. A dependency whose scope is not known counts |
| `--unpacker PROGRAM` | the rar/7z extractor to use (`unrar`, `7z` or `bsdtar`); by default the first one on `PATH` |
| `--lookup auto\|local\|online` | where lookups are answered; see [Local datasets](#local-datasets). Default `auto` |
| `--maven-mirror URL` | fetch Maven Central files (checksums, POMs, jar directories) from a mirror of Maven Central, for machines far from it. Hash search and deps.dev still go to their own hosts. The mirror must serve Central's files unchanged and honour `Range`, or whole jars are downloaded. The result names the mirror (`options.mirrors`, `data_sources.online`) |
| `--offline` / `--max-age H` | no network: local datasets and the response cache only / refetch online vulnerability data older than H hours (default 12) |
| `--workers N` | parallel lookups (default 16). Maven Central search gets at most two at a time |
| `--cache-dir DIR` / `--db-dir DIR` | response cache (default `~/.cache/binwitness`, or `$BINWITNESS_CACHE`) / local datasets (see [Local datasets](#local-datasets)) |

When choosing among `pom.properties` files, binwitness checks every name of the same jar for
`artifactId-version` or `artifactId-version-classifier` before the extension. The longest matching
artifactId wins, with ties resolved by the longest version. In a jar selected by `--first-party-jar`,
a sole declaration matching neither the file names nor a first-party group identifies a shaded
component. The jar's own coordinate stays empty.

What is examined:

| Found in the delivery | How it is identified |
|---|---|
| any `.jar`, and plugins and libraries packed the same way (`.hpi`, `.jpi`, `.aar`, `.nar`, `.kar`, resource adapter `.rar`), at top level or nested in fat jars, wars, ears, zips, tars, images | SHA-1 lookup in the local hash index when installed; for a file it does not list, on deps.dev, then on Maven Central search. Otherwise the jar's own `META-INF/maven/**/pom.properties`, compared with the file published under those coordinates on Maven Central, then on the `--maven-repo` repositories: a matching published checksum makes the identification `exact`, matching entries make it `content`. A `.sha1` response counts only if it contains a 40-digit hexadecimal digest, including one in BSD format. |
| a jar with several `pom.properties`, none named after the file (renamed, and shading other libraries) | each declared artifact is compared with the jar entry by entry, the one named in the manifest first; the one whose published entries all match is the jar (`content`), the others are contained in it |
| renamed or re-zipped copies of a jar identified in the same delivery | every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and size of the identified jar: `content`, with no request. This also holds for a copy whose only `pom.properties` is not borne out by its file name and could not be compared with a published artifact (a library shaded into it, read offline), unless the identified jar is another release of the artifact it declares. A copy whose entries match jars identified as different components (releases that changed only the version) stays unidentified and lists them in `same_content_as` |
| jars with none of the above (Gradle builds, renamed and re-zipped), with `--class-search` | candidates come from three places, tried in turn: a class from the jar's main package looked up on Maven Central search, narrowed to the version the manifest or file name suggests; the artifact names the file name and manifest suggest, under the groupIds of that package and of identified jars of the same family (`spring-jcl` beside `spring-core`); and, with `--maven-repo`, the artifacts Central search lists for the class, at the suggested version. A candidate is accepted only if its published entries match the jar's (`content`); the hints themselves are never trusted. |
| shaded jars | extra `pom.properties` inside the jar become components contained in the jar (`contained_in`). So does a jar's only `pom.properties` when the jar's name does not mention it and either most of that artifact's published entries are missing (guice carries only cglib's) or the jar holds more entries of its own than the artifact has (a driver that bundles a compression library whole) |
| `netty-all` style artifacts | the module list in `META-INF/io.netty.versions.properties` |
| `package-lock.json` (v1-v3), `yarn.lock` (classic and berry), `pnpm-lock.yaml` | listed packages, with dev/runtime scope where the lockfile records it (npm, pnpm; yarn's does not). pnpm 9 and later state no scope per package: it is what the importers' dependencies lead to, and what pnpm installs to run itself counts as dev. An alias (`name@npm:other@1.0.0`) is named by the package it installs. Inside `node_modules`, only npm's own `node_modules/.package-lock.json` counts: the lockfiles that packages publish were never installed |
| `node_modules/**/package.json` | installed packages. The lockfile of the project one is installed for tells its scope: one beside that `node_modules`, or above it when the root `package.json` names the folder as a workspace. Without one that lists it, the scope is unknown |
| `requirements*.txt`, `*requirements.txt` and `requirements/*.txt` | the requirements with an exact version (`==`), scope unknown. Those without one are counted in a warning and listed in `unpinned_requirements`: which version is installed is not known, so no component is made of them. A file taken in with `-r` or `-c` that is not among the inputs, or whose name is none of these, is named in a warning |
| `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml` (also `pylock.<name>.toml`) | listed packages, with dev/runtime scope where the file tells (Pipenv's `default` and `develop`, pdm's `dev` group; for Poetry, every group but `main` is dev, as Poetry defines groups, one named `prod` included; for uv, what the project's dependencies and extras lead to is runtime, what only its dependency groups lead to is dev). A package from a repository, a folder or a URL is left out: the registry's package of that name is another one. All but `Pipfile.lock` are TOML, which needs Python 3.11 or later, or the `tomli` package; without either a warning says the file was not read |
| `*.dist-info/METADATA`, `*.egg-info` in `site-packages` or `dist-packages`, and `.whl` files | installed Python packages, in a directory or an image, with the scope told by a lockfile beside or in their environment (`app/poetry.lock` for `app/.venv`), else unknown. Python's own `ensurepip` holds wheels of pip and setuptools, which are listed too: only a newer Python replaces them. Those a Linux distribution installed under `/usr/lib` are not reported, and a warning counts them: the distribution patches them without changing the version that advisories go by |
| vendored `.js` files outside `node_modules` | byte-identical match with a file of an npm release (jsDelivr). A hash hit can name an npm release or a GitHub tag. For a tag, binwitness first verifies the file against the corresponding npm release. The index names one release even when many hold the same file, so the version is kept only when the releases before and after it hold a different file, or when a lockfile or `package.json` in the delivery declares a version whose release holds the file. Otherwise the file is listed in `scripts_without_version` with the releases found to hold it, and no component or vulnerability is made of it. A banner comment that names a release without a matching file gives a `declared` identification. Build configuration (`*.config.js`, `.eslintrc.js`) and plain sources under `src/`, `scripts/` or `tests/` (outside asset and library directories, with no license notice, UMD wrapper or minification) are the project's own and are not looked up (`project_scripts`). Of the files nothing matches, bundler output (webpack, Vite, Parcel chunks) is listed in `bundled_scripts`, the rest in `unmatched_scripts`. |
| a file whose extension says nothing (`app.bin`, `plugin.dat`) | its first bytes: a zip with classes of its own is examined as a jar; other zips, tars (also gzip or xz compressed), rar and 7z archives are opened |

Container images: `docker save` tarballs and OCI image layouts, packed as a tar or unpacked into a
directory; each platform of a multi-platform image is examined on its own. Layers are applied in order,
whiteouts included, so only files present in the final image are examined. Jars belonging to a JDK/JRE
installation (a directory with a `release` file beside `bin/java` or `lib/modules`) are skipped and counted.

Directories are walked with their symbolic links followed; a link back into a directory already walked is
not followed again. Entries larger than 16 MB are read from a temporary file rather than kept in memory,
and one that expands more than a hundredfold is skipped as a decompression bomb. Whatever is skipped (a
broken link, an archive that cannot be read, a bomb, a link inside an archive) is listed in the warnings.
Build caches are skipped and listed in `skipped_build_caches`: directories tagged with `CACHEDIR.TAG`
(Cargo's `target/`), `.next/cache`, `node_modules/.cache`, `.angular/cache`, `.parcel-cache` and the
like. Dependency files that binwitness does not read (`go.mod`, `Cargo.toml`, `Gemfile`, `composer.json`
and others, and a `pyproject.toml`, `setup.py` or `Pipfile` with no lock or requirements file beside it) are
named in a warning and in `not_covered`, so that a result without their dependencies is not taken for a
clean one.

The same file is sometimes published under several coordinates: a project that moved its groupId
(`com.oracle.ojdbc` and `com.oracle.database.jdbc`), a copy republished by someone else, a release that
did not change a jar. The component is named by the first of them in this order: the coordinates in the
jar's own `pom.properties`, one that matches the file name, one whose groupId the jar's packages are in,
the artifact with more releases in the hash index (the line that went on publishing; only with the index
installed), then alphabetical order. The hash index files each file under one coordinate only, often a
republication (commons-io in a NetBeans module, Bouncy Castle 1.38 under the old `bouncycastle` groupId),
and then lists no file under the original's version. The jar's `pom.properties` names the original in that
case, unless it names the indexed artifact itself with another version (`7.4.1` for `7.4.1.jre8`, a
snapshot). Failing that, the file name (`bcprov-jdk14-1.38.jar`) does, when the index knows that artifact,
lists no file for that version and numbers its releases the same way; of several groupIds that publish the
artifact, the one the packages are in is taken, then one with releases before and after that version, the
indexed one, the one with more releases. When the indexed coordinate fits the file name too
(`activation-1.1.1.jar` under `one.gfw:activation`), it gives way only if it is a one-off outside the jar's
packages: the indexed groupId has no other version of the artifact and the packages are not in it, while a
groupId they are in (`javax.activation`) published earlier versions and lists no file for this one. A
project that moved its groupId goes on releasing under the new one, so it stays; so does a coordinate
whose packages' groupId began later (`dom4j:dom4j` 1.6.1, not `org.dom4j`). A jar whose contents match several copies
of the same release is named by the one whose packaging differs least from it: the original, not the
`commons-collections` that `org.lucee` republishes. The rest are listed with the file
(`also_published_as`), and advisories filed under any of them count for the component, marked with the
coordinate they name.

### Output

| File | Content |
|---|---|
| `binwitness.json` | everything: components with evidence, locations, file hashes, published-artifact comparison, other coordinates of the same file, licenses, vulnerabilities with the [reachability](#reachability) of each affected component, upgrade advice; first-party and unidentified files; warnings; data sources with fetch times |
| `sbom.cdx.json` | CycloneDX 1.5 SBOM with vulnerabilities, identity evidence, occurrences and the [dependency graph](#dependency-graph). A component found in several different files has one entry per file, each with its hashes; first-party and unidentified jars are `file` components with their hashes. Recognized SPDX expressions go in `expression`. Other declarations retain their text in `license.name`. Licenses identified by name use `license.id` when available. `metadata.component` describes what was scanned. A vulnerability's reachability is a `binwitness:reachability` property, not a VEX `analysis`: "no path found" is not "not affected" |
| `sbom.spdx.json` | SPDX 2.3 SBOM with the same packages, one per input and per file, each with its checksums, purl and declared license. `CONTAINS` follows where each was found (a jar in a war, a library shaded into the jar it is in), `DEPENDS_ON` the dependency graph. Vulnerabilities are `SECURITY` references to OSV on the packages they affect. Declarations keep explicit GPL, LGPL and AGPL `-only` and `-or-later` identifiers and recognized `WITH` exceptions. Unrecognized declarations use a `LicenseRef-` that carries the original text |
| `components.csv`, `vulnerabilities.csv` | the same in spreadsheet form, UTF-8 with a byte order mark so that Excel reads non-ASCII paths correctly. The last three columns of `components.csv` are the upgrade advice, the release family and [what brings an npm package in](#what-brings-an-npm-package-in); for a family member the advice is the family's, with its own in parentheses. The last two columns of `vulnerabilities.csv` are the reachability of each affected component, in one line, and whether the finding affects development dependencies alone. A cell that a spreadsheet would run as a formula (a file named `=cmd…jar`) is written with a leading apostrophe |
| `candidates.csv` | the [NVD candidates](#nvd-candidates), one row per record and component. When candidates were not looked for, a single row says why |

When a lookup fails (a service is down, or `--offline` finds nothing cached) or a lock file cannot be
read, the summary has an `INCOMPLETE` line saying what was not checked, `summary.incomplete` in
`binwitness.json` counts it, and each component whose vulnerabilities were not looked up has
`vulnerabilities_checked: false`. No vulnerabilities there means "not checked", not "none". So does a
record of the local OSV copy that is not read as affecting the version in use but lists the versions it
affects in a form that cannot be read (a version that is not text, a range without its events or without
an `introduced` event, an entry of the package with neither versions nor a version range): it cannot be
read as leaving that version out, so the package is not checked. If OSV repeats a page token, the scan
keeps findings already read and marks the lookup incomplete. Upgrade advice needs all pages of the
package's advisories.

Severity comes from the advisory where it states one (GitHub's rating). Otherwise it is computed from the
CVSS v3 vector. Records from the OpenSSF malicious-packages feed count as critical. Findings are merged by
CVE, so a GHSA and its CVE are counted once. A finding is `malicious` when any record merged into it comes
from the malicious-packages feed; each component under `affects` has a `malicious` of its own, which upgrade
advice and the summary go by, so that a package that only shares the CVE with a malicious one is not taken
for one. Each finding lists the fixed versions per component and the date CISA added it to the Known
Exploited Vulnerabilities catalog, if it is there.

Licenses are taken from the artifact first: the embedded `pom.xml`, the `Bundle-License` header or a
LICENSE file, read in full so that exceptions appended after a GPL text are seen. When the artifact has
none, binwitness uses the registry (deps.dev) and then the published POM, including its parents. Licenses
are grouped into families: `permissive`, `weak-copyleft`, `copyleft-with-exception`, `strong-copyleft`,
`source-available`, `unknown`. Names are given as SPDX ids, with the version the text states
(`The Apache Software License, Version 2.0` is `Apache-2.0`, `New BSD License` is `BSD-3-Clause`). A name
that does not say which version or variant, such as a bare `BSD`, is kept as it is. A GPL text that says
neither "only" nor "or later" keeps SPDX's older id (`GPL-2.0`, `GPL-2.0-with-classpath-exception`), which
claims no more than the text does.

### Dependency graph

Each jar's dependencies are those its own POM declares (`META-INF/maven/.../pom.xml`). A jar that carries
none, such as a Gradle build, takes those of the POM published with it, if the file is the published one.
A dependency is linked to a jar delivered with the one that declares it: in the same innermost archive
(a war, a distribution zip), the same container image or the same scanned directory, or carried inside it
(a Spring Boot jar's `BOOT-INF/lib`). It is matched by groupId and artifactId; versions are not compared,
since the version delivered is the one the build chose. Test dependencies are left out; provided and
optional ones count when the delivery carries them anyway.

In `binwitness.json`, `depends_on` on each component and first-party or unidentified jar lists what it
depends on, by purl (`file:<sha1>` for a jar without one). `[]` means none of its dependencies is
delivered, `null` that they are not known. `summary.dependencies` counts where they were read from. The
SBOMs carry the same graph: `dependencies` in CycloneDX, `DEPENDS_ON` in SPDX. A jar whose dependencies
are not known has no entry there, and each input depends on the jars in it that no other jar there
depends on.

### What brings an npm package in

Most vulnerable npm packages are not dependencies of the project but of its dependencies, so the version to
change is somebody else's. For each npm package with findings, binwitness reads from the lock file who
requires it, in which range, and by which way the project's own dependencies lead to it:

```
  high     CVE-2022-24999       qs 6.7.0, upgrade to 6.16.1, brought in by express@4.17.1
```

`introduced_by` on the component in `binwitness.json` has one entry per lock file: `direct` (whether the
project requires the package itself; `null` when the files do not tell), `required_by` (each package that
requires it and the range it declares, `package: null` for the project), and `paths`, a shortest way from
each of the project's dependencies that leads to it, those of runtime dependencies first: ten at most, with
their number in `paths_total`. The upgrade advice says what follows for its target:

| Caveat | Meaning |
|---|---|
| `within-ranges` | everything that requires the package takes the target, and every copy found comes from a lock file: updating the lock file is enough (`npm update qs`) |
| `held-by-range` | something declares a range that leaves the target out, and the caveat names it: upgrade that, or pin the target with `overrides` or `resolutions`. When the project's own `overrides` or `resolutions` hold the package back, the caveat names those |
| `embedded-in-host` | the copy came inside another package's archive (`npm` itself ships its dependencies so): only a release of that package changes it |

npm lock files of version 2 and 3, pnpm's and those of yarn 2 and later state what the project requires;
for npm's version 1 and yarn 1 it is read from the `package.json` beside them and in the workspaces it
names. Without one, `required_by` is still given. What the project sets a package to in `overrides` (npm)
or `resolutions` (yarn) is in the root `package.json` alone, and in `overrides` of the entry. pnpm does
not record the ranges its packages declare, so for a package behind another one neither range caveat is
given. Whether a later release of the package in between takes the target is not looked up.

### NVD candidates

A finding is an advisory that names the component's package. Some CVEs never get one: GitHub leaves its
advisory unreviewed, or has none, and NVD describes the CVE only by product, as a CPE (`vendor:product`)
with a version range. binwitness links a package to a CPE when the CVEs OSV attributes to the package
show it, and lists the CPE's other NVD records that cover the component's version as candidates. In the
example at the top, 22 of the 34 components have a learned CPE, and two records come up:

- CVE-2023-35116 on jackson-databind 2.9.10, through the CPE `fasterxml:jackson-databind`. 77 of the
  package's 77 CVEs with a CPE carry it. NVD marks the record as disputed: the vendor does not accept it
  as a vulnerability.
- CVE-2026-62380, through `netty:netty`, the one CPE NVD uses for every netty module. The record's text
  names the module, `io.netty:netty-codec-socks`, so the 16 other netty modules are left out. It stays on
  netty-all, whose jar holds the two classes the record names, and reaches the netty-codec-socks inside
  netty-all by name: that module has no CVE of its own to learn a CPE from.

A CPE is linked with a package when all of these hold:

1. it is on at least 30% of the package's CVEs that NVD gives a CPE, and on at least half as many as the
   package's most frequent CPE (one product can go by several names);
2. at least half of its CVEs that OSV attributes to any package belong to the package's project or a
   subproject of it (for Maven, the groupId cut to its first three parts, so that `org.apache.tomcat.embed`
   counts as Tomcat's; for npm, the scope): a product that bundles libraries collects the CVEs of many
   projects;
3. it is on at least a quarter of the project's CVEs that NVD gives a CPE;
4. of the package's CVEs that carry it and give versions on both sides, on at least half NVD's versions
   for the CPE meet OSV's for the same package and ecosystem. They share a fix or a version either side
   names (a bound or a listed version) that both cover. A product that bundles the package numbers its
   own releases (a suite at 10.x shipping a library at 2.x), and no version of the package falls in them.
   The summary counts the links refused this way.

Package names are never compared with product names. A package with no such history gets no candidates,
and the summary counts it as not checked. A link learned from a single CVE is marked as resting on one
CVE, the weakest kind.

An artifact relocated to new coordinates is the same library published on under them, and a CPE learned
for either stands for both: `com.mysql:mysql-connector-j` has too few CVEs of its own to learn one, and
`mysql:mysql-connector-java`, which it took over from, has plenty. Only the last POM of the old coordinates
says so (`<distributionManagement><relocation>`), and that version has no jar. binwitness reads it (and,
for the other direction, the component's own) for a package OSV has advisories for under the same
artifactId and another groupId, or under one that differs only in how far its last word goes (`-j`,
`-java`), and only when that package has a CPE the component lacks. Such pairs are reached by a "link
learned for relocated coordinates"; `learned_for` and `relocated_by` name the package the link was learned
for and the POM that says it moved. The summary counts the POMs that could not be read; in an offline scan
those are the ones not in the cache.

A record is left out when NVD rejected it, when an advisory in any installed OSV dataset attributes the
CVE to a package (withdrawn advisories included; for another module of the component's project, see
below), when the scan already reports it, under its own id or an alias, or when its CPE is for another
language runtime (`target_sw` such as `node.js` on a Maven package). Records NVD marks as disputed are kept
and flagged. A CPE that NVD lists only together with another product (a platform) is marked as conditional,
including when one node requires both. When several matches cover a version, an unconditional match
takes priority, then one with an explicit start.

OSV often attributes a CVE to another coordinate of the project only: the release as a whole, a POM or a
distribution without a jar (`org.apache.tomcat:tomcat`), or the module the flaw is in, while the delivery
holds a jar that bundles it (the classes of `tomcat-catalina` inside `tomcat-embed-core`). Such a CVE
reaches a Maven component of the same project (groupIds alike in their first three parts) through the CPE
linked with the component, or through a CPE in the CNA's record while NVD has not analysed it, when the
OSV advisory for that coordinate lists the component's version. It does not when OSV attributes it to a
build of the component's own module: that is OSV's judgement on it. Whether the coordinate publishes a
jar at that version is read from the hash index and, for a version the index lacks (it records one
coordinate per file, so a version republished elsewhere has no file under its own), from the
`<packaging>` of that version's POM; in a `local` scan, from the cache only.

- A jar (`sibling: aggregate`): the pair is made only when the component's jar holds that module's own
  classes: those of them the CVE's fix changed, else those the record names, else at least half of them,
  from its jar in the delivery or the file listing of its published jar (read with range requests). A
  class the record names that the module does not have says nothing: netty-codec holds the base class a
  flaw of netty-codec-mqtt goes through. When the classes it names are the module's and the jar holds none
  of them, classes of the fix the jar shares with the module say nothing either: one commit of a release
  can fix a dozen flaws.
- No jar (`sibling: umbrella`): the CVE goes to one module of the project at that version: the one the
  record or the vendor's advisory names, else one that holds the classes the fix changed, or, holding none
  of them, the classes the record names (the commits cited may fix one parser of several the record
  names), else the project's main module, the one OSV attributes the most CVEs to. That last is flagged:
  module not determined by the record (`sibling_module_undetermined`). It is not chosen when the classes
  the fix changed, or the classes the record names (a Java source file it names, `UserController.java`,
  counts), are known to be missing from its jar: the flaw is then in a module the delivery does not hold
  (`sibling_classes_not_in_jar`). Commits of another line of the project, whose packages the jar has none
  of (Netty 3's `org.jboss.netty` for `io.netty`), say nothing. Not when OSV attributes the CVE to a
  module with a jar as well (`tomcat` with `tomcat-embed-core`), or a finding of the scan puts it on a
  module of the project at that version (an online lookup may know an attribution the local copy lacks):
  that module places the flaw.

Such pairs have `basis` `sibling`, the coordinates OSV attributes the CVE to (`attributed_to`), the kind
(`sibling`), what decided (`sibling_evidence`: `fixed_classes`, `named_classes`, `listing`,
`modules_named` or `main_module`), and OSV's versions for that coordinate (`versions_from` `osv`). The
pairs not made are counted in the summary's `pairs_left_out` and in a warning: the jar holds none of that
module's code (`sibling_classes_not_in_jar`), its POM or listing could not be read (`sibling_not_read`;
offline, the warning says how many an online scan can tell), nothing tells (`sibling_not_told`: no POM is
published, or the component's own entries are unknown), or the CVE is placed on another module
(`sibling_on_another_module`). `siblings_not_read` counts the POMs and listings not read.

A pair is marked `corroborated` when it stands on more than the learned link. All of these hold:

1. a record states where the affected versions begin, on the component's own major line: NVD's range, the
   advisory the pair's versions are from, or the CNA's own record when all of it is about one product (NVD
   often writes one range across the lines the CNA lists apart, `8.5.0` up to `9.0.121`). A range open at the
   bottom covers an old version without anyone having said so of it;
2. nothing points elsewhere: the record is not disputed, the pair is not conditional, and it carries none of
   the flags below;
3. one of these places the flaw in the jar, and `corroborated_by` tells which:
   - `fixed_classes`: the jar holds classes changed by the commits the record cites as the fix (those NVD
     tagged as the patch, or the CNA's when NVD has not analysed the record), and the link does not rest on
     one CVE. For a `sibling` pair they are classes of the module OSV names, and any commit the record cites
     will do: the advisory OSV holds already places the CVE in the project;
   - `vendor_advisory`: the vendor's own advisory names this very module, and the jar is not known to lack
     the classes of the fix.

Of the candidates of seven deliveries (3,627 pairs), 407 pairs are corroborated, 371 by the classes of the
fix and 36 by the vendor's advisory. 292 of them are on `tomcat-embed-core`: 37 Tomcat CVEs, those of 2026
that no reviewed advisory names yet and older ones OSV places on `tomcat-catalina` or `tomcat-coyote`, each
with the versions a record lists and classes its commits changed. Of the CVEs Apache lists for the Tomcat
versions in those deliveries, 56% are findings and 93% findings or corroborated candidates. A corroborated
pair is still a candidate, kept out of the finding counts: no reviewed advisory names the package, and class
members are not compared, so a fix to code that an old version does not have yet reads the same.
`summary.candidates` counts them (`corroborated`, `pairs_corroborated`, `pairs_corroborated_by`), and
`candidates.csv` has the column.

The record's text is read for what it names. When it names Maven modules of the package's project, by
coordinates (`groupId:artifactId`) or by an artifactId that carries a build (`bcpkix-fips`,
`bcpkix-jdk18on`), the candidate is kept to those modules, in whichever build the scan has: it reaches
them even where no CPE could be learned for them, and leaves out the project's other modules, except a
jar that holds a class the record names (an all-in-one jar). A build named on its own is placed by the
groupIds that OSV and the jars at hand know for its module, and the hash index when it is installed; one
that cannot be placed is ignored. A module that the package's own name begins with still counts for it
(`bc-fips`, the provider of the FIPS edition, for `bcprov`), so a near miss keeps a pair rather than
drops it. An artifactId named without a build (`camel-http`) takes nothing out: such a record often names
the path a flaw is reached through, while the flaw lives in a shared module. The summary counts the pairs
left out. Five more things are flagged, never acted on:

- same flaw as a finding: the record cites a CVE of one of the component's findings, or that finding's
  record cites the candidate (a copy of a flaw in another product gets a CVE of its own);
- names only another language: the record names a binding in another language (the Go client, the C
  library) and none in the package's own. In a list of bindings a language counts however it is written
  ("go bindings", "nodejs and D lang bindings"), JavaScript included, which elsewhere in the record of a
  Java library is too common to tell anything. Java ME is another language;
- named classes not in this jar: the record names classes (`org.example.Foo`, or a name of three or more
  words such as `UrlFilenameViewController`) and the jar holds none of them. Case is ignored and relocated
  (shaded) copies count. When the jar holds one of them, the others are not listed: a record often names
  a JDK class or one of the application's beside the flawed one, and classes in `java.*` are never
  missing. A two-word name counts as a class only when some jar of the scan has a class by that name, and
  counts as missing only when the record names a member of it (`HTTP2Flusher.terminated`) or the fix changed it:
  `BigInteger` is the JDK's. A library shaded into another jar (netty-codec-mqtt inside netty-all) holds
  classes in the package whose folders include every word of its artifactId
  (`io/netty/handler/codec/mqtt`) and its subpackages. The deepest matching package wins. A class
  with no unique match may belong to any shaded library and counts as missing for none. A class can
  also be missing because the record names one of another
  library (a gadget in a deserialization flaw), or one that came in a later version than the one in use;
  then the flaw is not in this version either;
- the vendor's advisory names another module: with the `spring` dataset installed, Spring's own advisory
  of the CVE names modules of the project, and not this one. The modules it names are reached by name, as
  if the record named them, but no pair is left out for it: a vendor may name the module a feature is used
  through rather than the shared one the fix changed (the fix of CVE-2025-41232 changed only
  `spring-security-core`; the advisory names `spring-security-aspects`). Of the Spring advisories that
  name modules and that OSV attributes too, 23 of 137 name none of the packages OSV does (October 2026);
- none of the classes its fix changed in this jar: with the `fixes` dataset installed, the GitHub commits
  the record cites in the project's own repository are read for the main-code classes they modified,
  deleted or renamed (by their names before the fix; from the commits NVD tagged as the patch when it
  tagged any), and the jar holds none of them. Java files count under `src/main/` in `java`, numbered Java or JDK
  directories (such as `java17` or `jdk1.4`), `kotlin`, `groovy` and `scala`, and under top-level `java/` in
  Ant builds such as Tomcat's. Templates in `resources` or `webapp` are excluded. For a record NVD has not
  analysed, the commits its CNA's record cites count in the repositories that the CVEs OSV attributes, under the same product name, cite; for Apache Tomcat, the
  commits its security pages list for the CVE count as well. For a CVE OSV attributes to a module of a
  project it knows other modules of (one that reaches another module's jar, above), the commits its OSV
  advisory and NVD record cite count when NVD tagged them as the patch or another advisory of the project
  cites their repository. Multi-release and relocated copies count, and
  so do classes a shaded library may hold as above. Classes the fix added are listed apart and not looked
  for, since an affected version lacks them. A jar that holds some of the classes is not flagged: a fix
  often changes a class every module shares as well. A class can also be missing because it had another
  name in an older version, and a commit cited as the fix is not always the fix itself. In the candidates
  of the delivery below, 102 of 656 pairs were flagged; none of the 73 of them judged on review was real
  or plausible. Of the 70 pairs that Apache Tomcat's records reached in three deliveries, the 39 on a
  module the fix did not change were flagged, and none of the others.

Candidates are leads for manual review. A CPE names a product, and a product can be wider than the
component: one CPE may stand for every module of a framework, as with netty above, or for a vendor's
drivers in several languages. They are not counted with the findings, do not take part in `--fail-on`,
and are left out of the SBOMs and `vulnerabilities.csv`. They are written to `binwitness.json`
(`candidates`, and the evidence of each link in `candidate_links`) and to `candidates.csv`. There the
learned-link column reads like `3/6 / 3/4 / 3/6; versions meet on 3 of 3`: the package's CVEs with the
CPE out of those with any CPE, the CPE's attributed CVEs of the same project out of all its attributed
ones, the same as the first for the whole project, and on how many of the CVEs it was learned from that
give versions on both sides the versions meet. The next column lists the CVEs the link was learned from.
Further columns say how the pair was reached (a learned link, one learned for relocated coordinates, a
learned link for a CVE OSV attributes to another module, named in the record, named in the vendor's
advisory, or one of the ways of the
[CNAs' records](#before-nvd-the-cnas-records)) and whose
versions decided it, name the CNA, the product its record names and the day it published the record, list
the modules the vendor's advisory names and the classes the fix changed (with those the jar holds, and the
commits they were read from), and give the flags.

Candidates are also where a new CVE shows up first. A CVE is often published with a CPE weeks or months
before an advisory names its package. In the candidates of one delivery of about 1,100 jars, scanned in
late October 2026, 37 records were judged real or plausible on review for at least one component; 30 of
them were published from June 2026 on, and 36 had only an unreviewed GitHub advisory. The CNAs' records
brought 64 more that NVD had given no CPE yet, 47 of them published in October 2026; of the 40 judged on
review, 32 were real or plausible for at least one component.

Candidates come from local copies, in every lookup mode: the `nvd` dataset and the OSV dataset of
each ecosystem (`binwitness db sync nvd vulns`), and the `cvelist` records, the `spring` advisories and
`fixes` when installed. Only the POMs that tell a relocation or a packaging, and the file listings of the
jars of other modules, are read from the Maven repositories, or from the cache in an offline scan.
An online scan takes its findings from the online services and its candidates from these copies. Their
dates are given in the summary and in every row of `candidates.csv`. Without the copies, the summary says
candidates were not checked, never that there are none. NVD records still awaiting analysis have no CPE
yet; the summary counts them by status.

### Before NVD: the CNAs' records

NVD gives a record its CPEs days to months after the CNA (the organisation that assigned the CVE: Apache,
GitHub, VulnCheck and some 500 others) published it, and defers many for good. Until then the CNA's own
record is all there is. With the `cvelist` dataset installed, binwitness reads these records, as the CVE
Program publishes them in [cvelistV5](https://github.com/CVEProject/cvelistV5), for CVEs that OSV
attributes to no package. A record reaches a component in one of four ways, given as the `basis` of the
pair:

| `basis` | The record reaches the component |
|---|---|
| `cna_package` | by the package it names: `groupId:artifactId`, or a Maven repository URL whose path is the coordinates of a package OSV or the hash index knows. Other builds of the module are reached as for a record that names coordinates |
| `cna_cpe` | by a CPE it carries that is linked with the package, as above |
| `cna_learned` | by its product name, linked with the package the way a CPE is: by the four conditions above, from the CVEs OSV attributes and whose CNA records name one product. Names are compared in words, so "The Eclipse Foundation / Eclipse Jetty" and "eclipse / jetty.project" are the same product. When the package and product share only one CVE, the product name must also read as the package: a word of the product name, other than words such as java, server or apache, is a word of the artifactId |
| `advisory_direct` | with the `spring` dataset installed, Spring's advisory of the CVE names the module and gives the affected versions |

A CPE or a product name stands for a package only while NVD has not analysed the record, and not for a
record that names its packages. A record NVD has analysed whose CPEs are not linked with the package is
mostly about another product. Taking the product name for it in October 2026 would have reached the ACS
AEM Commons library with 1,023 records of Adobe Experience Manager, and the Java driver with 19 of
Oracle's "MySQL Connectors", which are about Connector/Python. The package and the advisory name a module
on any record, unless NVD's CPEs for the record are linked with the component; then NVD's versions
decide. A pair is given once, by the first way that reaches it: NVD's learned links, a module the NVD
record or the vendor's advisory names, then the four ways in the table's order. `versions_from` says whose
versions decided (`nvd`, `cna` or `advisory`), and `record_from` whether NVD has the record with a CPE
(`nvd`) or only the CNA's is there (`cna`). Every candidate gives the CNA's short name and the dates of its
record (`cna`, `cna_published`, `cna_updated`).

Versions are read in the terms of CVE JSON 5. When ranges overlap, `unaffected` takes priority,
then `affected`, then `unknown`. Outside every range, the default status applies. A default of `affected`
is inconclusive alongside affected ranges with an upper bound (including `<` or `<=`), since the vendor
may never have checked later versions. A default of `unknown` or a missing default is also inconclusive.
**A version the default calls unaffected is one the vendor did not list, not one
it found safe**: a CNA usually lists the release lines it supports, and older lines may have the flaw
unremarked. A record that does not tell is not given, and the summary counts the pair as left out. Git
commit ranges are not read. A range typed `semver` whose versions are Maven's (Tomcat's `9.0.0.M1`) is
compared as Maven versions, and a range that starts at a product named in words ("Apache Ant 1.9.x" up to
1.9.15) starts at the release line the words give. A `lessThanOrEqual` end includes 1.9.15.

The flags of NVD's records apply as well, read from the CNA's description and the program files it names,
and one more:

- only on a line below those listed (`below_listed_lines`): the record gives affected ranges on two or
  more release lines, and the version is affected only by the range from the first version up, on a line
  older than the one that range ends on. The vendor listed the lines it supports and swept older ones in
  without looking: Spring's advisory of CVE-2026-47857 lists reactor-core up to 3.4.41 and lines 3.5 and
  3.8, which flags 3.3.13. A single range from the first version up is not flagged: that is the vendor
  saying every earlier version is affected.

Pairs reached by a CPE or a product name are also left out when the record's text names another module
of the project, as for NVD's records, or when the CNA's package name is an artifactId stem that leaves the
build out (Bouncy Castle writes `bcprov`, `bcpg`). The summary counts the pairs left out by reason and the
pairs by `basis` and by `versions_from`.

### Upgrade advice

For each vulnerable component, binwitness reads every advisory of its package and the list of versions
actually published, and works out which release leaves the findings behind. The result is the `upgrade`
block of the component in `binwitness.json`, the `upgrade` column of `components.csv` and the
`binwitness:upgrade` property in the SBOM; the summary's worst findings show it too.

| Verdict | Meaning |
|---|---|
| `upgrade` | a later release on the same major line is outside every advisory of the package |
| `upgrade-across-major` | only a later major line leaves out more advisories; compatibility is not assessed |
| `partial` | the best release on this line still falls inside some advisories, and no other line does better |
| `relocated` | the artifact moved to new coordinates (its POM says so), and a release there leaves out more advisories than any release of the old ones: `target_package` names them, `same_coordinates` keeps the advice for the old ones |
| `no-published-fix` | no published version of this coordinate leaves out more advisories (log4j 1.x): replace or remove it |
| `remove-malicious` | a malicious package: remove it; no version of it is an upgrade. If the package advisory lookup fails, the advice still stands with an `advisories-unread` caveat. The component counts toward `summary.incomplete.upgrade_advisories_not_read` and MCP reports `lookups_complete: false` |
| `unverified` | the version list or the advisories could not be read (one of them not a record, or listing the versions it affects in a form that cannot be read); the advisories' own fixed versions, where they were read, are listed, unchecked |

How the target is chosen:

- The candidates are the published versions later than the one in use. Pre-releases are left out unless
  the version in use is one, and so are deprecated npm versions and withdrawn (yanked) Python ones. When only a pre-release would leave out
  more, a caveat names it.
- Each candidate is checked against all of the package's advisories, including those that do not affect
  the version in use, so the target is not a version that a later advisory covers. The winner has the
  fewest remaining findings, weighted by severity (one critical outweighs any number of highs; an unrated one counts as medium); among
  equals, the lowest version.
- A line is the first number of the version (`2.x`); calendar versions (`20231013`) form one line, and
  each npm or Python `0.y` is a line of its own. The verdict is `upgrade-across-major` only when a later line
  improves on both the version in use and the best candidate on its line, if any. A candidate on the
  current line is also given when it improves on the version in use.
- A fixed version that an advisory names but that was never published (a branch that stopped receiving
  releases, or a fix filed under the package's old name after it moved) is listed in
  `fix_versions_not_published` and never proposed.
- Variant builds keep their variant even after a move to new coordinates. Guava `-jre` stays on `-jre`
  and a driver built for `.jre11` stays on `.jre11`. A target without the suffix gets `flavor-dropped`. When the
  version in use has no variant and the best target is one (`1.2.83_noneautotype`), a caveat says so and
  names the alternatives. Variant builds that do equally well are all named (`33.7.2-android or 33.7.2-jre`).
- Maven artifacts of one group at one version (`spring-core`, `spring-web` and `spring-webmvc` 5.3.4) are
  released together and upgraded together, so they form a release family with one target: a version every
  member is published at, chosen by the advisories of all of them. Families are listed in
  `upgrade_families`, each member names its family in `upgrade_family`, and `per_member` shows what each
  member would need on its own. When some members stop being published, a caveat says so.
- Caveats state what the advice does not know: a component bundled inside another artifact has to change
  with its host, a modified jar may carry local changes, declared coordinates are unverified, a finding
  that came through another coordinate of the same file has its fixed versions listed separately, a
  development dependency may not ship, what requires an npm package may not take the target (see [What
  brings an npm package in](#what-brings-an-npm-package-in)), and a target whose license is more restrictive than the version
  in use, or not one binwitness classifies, is named with both (`license-changes`: Elasticsearch 7.11 went
  from Apache-2.0 to Elastic-2.0 or SSPL-1.0). Both sides are read from the registry, only when licenses
  are looked up.

Version lists come from `maven-metadata.xml` on Maven Central (through `--maven-mirror` when given) and
the `--maven-repo` repositories, from the npm registry and from PyPI. With the local hash index installed, `auto`
uses the index when it contains every fixed version the advisories name. A pre-release such as
`2.0.0-RC1` does not establish that `2.0.0` was published. The advice gives the date of the index.
In `local` mode the index is the only list, so a missing fix gives the verdict `unverified`. npm and Python
advice needs the registry or a cached answer.
Whether a Maven artifact left at `partial`, `no-published-fix` or `upgrade-across-major` moved to new
coordinates is read from the POM of its latest version, from the cache in an offline scan.
`relocation-unchecked` explains whether the move itself could not be established or the destination is
known but its version list or advisories could not be read. The comparison counts both remaining and
new findings at each target and uses the higher severity when the two coordinates disagree.

### Reachability

A finding says that the version delivered is affected. Whether the flaw can be exploited depends on four
things in turn: the component is there; its flawed code is called; an attacker's input reaches that code;
privileges, configuration and the environment allow the flaw. For Java, binwitness answers the second, at
the granularity of classes, and annotates each finding with the answer. The other three are not judged.
No finding is removed, downgraded or left out of a count for its annotation: it is evidence for the
reviewer, not a filter.

Each pair of a finding and a component it affects gets one of three answers, in `reachability.finding`:

| Answer | Means |
|---|---|
| `potential_path` | a chain of classes leads from the application's code to a class the fix changed or the advisory names. Each step is confirmed by bytecode or inferred from a name or a framework's rule, and says which; `evidence` is that of the weakest step, the entry point's included. The chain is in `chain`, the entry point in `entry` (with `inferred_from` when only a file or a rule makes it one), the application searched in `application`, the targets reached in `reached`. `same_name` says when the chain starts at the application's own class of the target's name, so that which copy runs is not known; such an answer is `name_rule` at best |
| `no_path_found` | no chain was found within the analysis. **This does not mean the flaw cannot be exploited**: the analysis does not see what is listed below. `searched` gives how many applications and entry classes the search started from and how many classes it reached; `if_created`, when there is one, gives the chain there would be if something outside the analysis (a framework configured to, a deserializer) created a class no analysed code creates: its `target`, what would have to be created (`assumes`: for each step through dispatch, in order, a list of classes one of which would have to be created; one of each list, for every list), the `entry` it starts at (with `inferred_from`, as above), the `application` and the `chain`. `serializable_targets` lists the targets that are `Serializable` and of which, or of a subclass of which, an instance can be made: an attacker's serialized stream could make one without any call path. It is a hint from the class's type alone: whether the application deserializes a stream an attacker controls is not judged. `fix_incomplete` says when some of the fix commits could not be read, so that classes only they changed are not among the targets |
| `not_analysed` | no search was made, and `reason_code` says why: the component is not Java (`not_java`); the application it is part of holds no application code (`no_application_code`), or holds some but none of its class files could be read (`application_unreadable`); the component's classes were not read (`classes_unknown`); neither the fix nor the advisory names a class it holds (`no_target`); every class the fix or advisory names holds only compile-time constants, which the compiler copies into callers (`constants_only`); the application's classes folder holds a class of the name of every target, which is loaded instead of the component's copy (`target_shadowed`); or the option was off (`turned_off`: with `--no-reachability` every Java pair still gets this answer, so that its absence is never read as "not reachable") |

Every answer carries `judged`, which says what it rests on: whether the application's classes can call the
finding's classes, and not whether an attacker's input reaches them, nor privileges, configuration and the
environment. A `not_analysed` judged nothing at all. A component in several applications (two wars) gets
the strongest answer among them, and `applications` lists those with a path, those without, and those not
searched with the reason (`not_searched`; `target_shadowed` when the application's own classes shadow every
target it holds). Targets the component holds whose copy an application's own class of the same name
shadows are listed in `shadowed_targets`; the brief says how many of the targets were searched. A
`no_path_found` whose component another application also holds, one not searched because its class files
could not be read or its own classes shadow the targets, says so in its brief.

The search reads every class file in the delivery with the standard library's parser; nothing is loaded
or run.

- **Applications** are searched each on its own: every war, every Spring Boot jar, and what is in
  neither. A war's classes, in whatever folder of it, cannot call another war's. A war also sees the jars of
  the delivery that are in no war or Spring Boot jar (an EAR's `lib/`, a server's libraries shipped beside
  it), since its class loader's parent may hold them, but not class files outside any jar; a Spring Boot jar
  sees only its own. An application's class loader loads its classes folder (`WEB-INF/classes`,
  `BOOT-INF/classes`) before its jars, so a jar's copy of a class the folder holds is left out; a shared
  jar's copy is kept, since the parent may load it first. When copies of a class remain that differ, which
  is loaded is not known: a step only some of them make is of `name_rule` grade and says which copy makes
  it. The versions of a class a jar holds under `META-INF/versions/` are copies too, since which one is
  loaded depends on the Java the application runs on. Service providers from versioned
  `META-INF/services` files are included alongside those from the base files.
- **Entry points** are the application's own classes, each with its kind (Spring request mapping, JAX-RS
  resource, servlet, web service, RPC service, `main` method, application class): the classes outside any
  jar (`WEB-INF/classes`, `BOOT-INF/classes`), a packed application's classes folder (`BOOT-INF/classes`,
  `WEB-INF/classes`, excluding a Spring Boot loader at the root even if the manifest names it),
  and non-packed jars that are no published library's (first-party, unidentified and not packed in a
  library, or declaring coordinates no release repository has, including `SNAPSHOT` versions), less the
  libraries shaded into them. Others are entry points by inference, as a step inferred from a name is:
  the servlets, filters and listeners the application's `web.xml` declares; a class another application
  file names (a bean in a Spring XML, a context class in `web.xml`); and, in a war, the servlets, filters and
  listeners a library's `web-fragment.xml` declares or its servlet annotations mark, and its
  `ServletContainerInitializer`s. Resources and the manifest can name entry points even when the
  application's classes folder is empty. A class named only in a comment is not counted.
- **Targets** are the classes the fix changed and the classes the advisory's text names (a nested class
  too, as `Parser$Inner`). Both count: Log4Shell's fix changed `JndiManager`, its advisory names
  `JndiLookup`. The fix is read from the diffs of the GitHub commits and pull requests the finding's records
  cite, taken in two tiers: first everything marked as the patch (by the local `fixes` dataset or by NVD's
  record in the local `nvd` dataset) or typed as the fix by an OSV record; else every one cited. In whichever
  tier is taken, both its commits and its pull requests are read. Never taken: an advisory database's own
  commits. The `fixes` dataset takes a cited commit to be another project's (of a
  product bundling the component, say) when its repository is not one the package's attributed records
  cite (any, when they cite none). That is a guess, as those records may cite only some of the project's
  repositories: such a commit is not taken on NVD's patch tag (`targets_from` names the tag left out, or
  `fix.note` when no commit or pull request remains) or a
  citation, but is when an OSV record types it as the fix. A commit the dataset set apart because nothing
  corroborated it as the project's (NVD had not tagged it and no other record cited that repository) is
  taken once NVD tags it or an OSV record types it as the fix, but not on a citation alone; a dataset synced before 1.3.0 does not say why it set a commit apart,
  so each is taken so until `db sync fixes`. A commit the local `fixes` dataset has read is taken from it.
  The others, and one an earlier version read, are read from the cache when this version fetched them
  before, else fetched. One an earlier version read stays so until `db sync fixes` reads it again: `db
  status` counts them, and a scan that could not fetch one (offline, say) tells how many it went without,
  and to sync. A path git quotes (one
  holding a non-ASCII byte, say) is read as git wrote it; a diff of more than 16 MB, or one whose file
  header cannot be read (a quoted name with an escape git does not write, a second path missing), is not
  read, and says so. `targets_from` names the source, the tier and who marked it, and where the diffs were
  read, as `fix commits (marked as the patch in the local fixes dataset; read from the local fixes
  dataset)`; targets of the last tier say `cited, none marked as the fix`, so that the weaker ground shows.
  `targets_total` counts the targets, `targets_searched` those an application with an entry point holds
  unshadowed: fewer when some are shadowed (`shadowed_targets`) or held only where there is no entry point.
  Classes holding only compile-time constants (at least one field, all `static final` with `ConstantValue`,
  only `()V` `<init>`/`<clinit>` methods, superclass `java.lang.Object`, no interfaces, no class
  annotations, and no reference to another non-JDK class) are excluded as targets and listed in
  `constants_only_targets`, because `javac` copies their values into callers so no runtime reference to the
  class remains; if none remain, the pair is `not_analysed` (`constants_only`).
- **Steps** from one class to the next, by their evidence:

| Evidence | The step is taken when |
|---|---|
| `bytecode` | the class calls a method of the next one, uses a field of it, creates it, extends or implements it, or makes a lambda or method reference of a method of it (which runs when the function object made is called) |
| `name_rule` | a name matches the reflection rule below, a string constant or a class literal (`Foo.class`) of the class names the next one, a `META-INF/services` file registers the next one as its implementation, a resource the class reads by name lists it (when a single constant lists several names separated by commas, semicolons or whitespace, each is tried), or the class loads a method handle of a method of it as a constant, with no call of the handle seen. Reading `META-INF/MANIFEST.MF` by name adds no step to the classes it lists. Reflection can create and call a class so named. A step only some of the differing copies of a class make, and a chain that starts at an entry point inferred from a file or a framework's rule, are of this grade too |
| `type_hierarchy` | the class calls an instance method through dispatch (`invokevirtual`, `invokeinterface`) on a type, and the next class is a subtype of that type that declares a non-abstract instance method of the name and descriptor called, of which, or of a subclass that inherits the method with no class between declaring it again, an instance can be made, but that no code the search reached creates (class hierarchy analysis). Such a step never makes a potential path; it is used only for `if_created`, whose `assumes` names the classes that would have to be created |

When a class calls `Class.forName` or `ClassLoader.loadClass`, the search also tries names assembled
from string constants in that copy of the class. A prefix or suffix counts only if the same method
loads it with `ldc` or `ldc_w` and concatenates strings using `StringBuilder.append`, `StringBuffer.append`,
`String.concat` or an `invokedynamic` backed by `StringConcatFactory`.
A dotted prefix of at least three parts can end inside an identifier.
A suffix starts with `.` or `$` and an identifier follows. One nonempty run of identifier
characters fits between them, as in `org.apache.activemq.openwire.v` + `12` + `.MarshallerFactory`.
With no suffix, only a prefix ending in a dot and a simple class name without `$` count. This broader
rule skips `java.`, `javax.`, `jdk.`, `sun.` and `com.sun.` and skips a pattern matching more than 32 classes.
A complete class name stays an exact match. The inference excludes self references and does not prove
which strings the call receives.

Only what a class's code does counts: an instruction that calls, reads, creates or loads, and the
bootstrap methods of the `invokedynamic`s it runs; a reference that sits in the constant pool unused draws
no step. A class file that cannot be read is listed with the reason, never guessed at: one cut short, with
an instruction, an operand or a constant it should not have, annotations nested more than 32 deep, or larger than
16 MB. What is read is checked as it is read; this is not the JVM's verification, and what is not read is
not checked. A class file that cannot be read changes nothing else in the scan: the same components,
findings, counts and warnings as with `--no-reachability`. A `META-INF/services` file is decoded as
`ServiceLoader` decodes it, in UTF-8 with a byte that is not UTF-8 replaced, so that a name holding one
names no class; the other files are searched for class names in ASCII, whatever their encoding. In a
service file, and in the other files whose comments are lines (`.properties`, `spring.factories`, YAML), a
comment runs to the end of its line, which, as in Java, is a CR, an LF or both, not another line separator;
an XML comment runs to its `-->`.

Of the targets reached, the chain shown leads to the one with the strongest evidence; among those, to a
class the advisory names before one the fix merely changed; then by the fewest steps inferred from names,
then the fewest steps. A call through an interface needs no inference at the level of classes: the class
that creates the implementation refers to it, and the search reaches it there. Classes using reflection are counted in
`insufficient_evidence` because they may reach more classes than the name rules can infer.

Log4Shell in a Spring web application shows why names are followed. log4j-api finds log4j-core at run
time, through a `META-INF/services` file and a class literal, and log4j-core's `Interpolator` loads
`JndiLookup` by its class name:

```
OrderController → LogManager → Provider → Log4jProvider → Log4jContextFactory → AbstractConfiguration
  → Interpolator → JndiLookup
```

The finding gets a potential path inferred from a name, where a search of direct references alone would
report no path.

A "no path found" holds only within what the analysis sees. It does not follow:

- reflection with a name obtained wholly at run time or outside the constant prefix and suffix rules above
- dynamic proxies and bytecode generated at run time
- dependency injection by type, and annotations other than the entry points listed (an application's own
  classes are all entry points)
- classes loaded from outside the delivery (an application server's, plugins, the JDK's)
- callbacks from the JDK, unless the class called back is reached otherwise
- deserialization: a `Serializable` class can be instantiated from an attacker's stream without any call
  path
- configuration files that name classes other than by their full name (XML, YAML, properties)
- scripts, templates and expression languages that call Java code
- native code

`binwitness.json` states all of this once, in its top-level `reachability`: the statement, each
application with the classes read and reached, the entry classes by kind, the class files that could not
be read with their reasons, the files that may name classes (a `web.xml`, a service file) that could not be
read (`unreadable_resources`), and what is not covered. A damaged entry leaves the others searchable.
A jar that cannot be opened counts as one gap in `unreadable_classes`, since the class count is unknown. The summary's
`reachable` line counts the answers, gives the share not analysed with its reasons, how many pairs rest on
fix commits that could not be read (`fix_partly_unread` in the JSON summary), how many had targets not
searched (`targets_partly_searched`) and how many had an application holding the component not searched
(`applications_partly_searched`); a finding among the worst is tagged with the strongest
answer over the components it affects and, when it affects several, the evidence of each path
(`[path: bytecode in 1, by name in 1 of 2 components]`, `[no path found; some fix commits unread]`).
Reading and searching a war of 24 jars and 10,224 classes adds about two and a half seconds to a scan; the
fix diffs are fetched once each, four at a time, and cached as the class names read from them. After five
failures GitHub is asked nothing more in that scan; what an earlier scan read is still used.

## Local datasets

Without any setup, binwitness asks online services and caches every answer, so the cache holds exactly
what your scans needed. You can also keep whole datasets on disk:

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
| `maven-hashes` | SHA-1 of every jar on Maven Central ([Trivy java-db](https://github.com/aquasecurity/trivy-java-db), then the additions to Central's own index) | 1 GB download, 1.5 GB on disk; then 10-50 MB every week or two |
| `nvd` | NVD CVE records that name an application (CPE), for [candidates](#nvd-candidates) | 235 MB download, 225 MB on disk; then 15 MB a day |
| `cvelist` | CVE records as their CNAs published them ([cvelistV5](https://github.com/CVEProject/cvelistV5)), for [candidates NVD has given no CPE yet](#before-nvd-the-cnas-records); needs `osv-maven` | 650 MB download, 130 MB on disk; then about 5 MB a day |
| `spring` | The Spring projects' security advisories ([spring.io](https://spring.io/security)), for the modules and versions each names, for [candidates](#nvd-candidates) | 260 kB download, 140 kB on disk |
| `fixes` | The classes changed by the GitHub commits that CVE records cite as their fix, or that Apache Tomcat's security pages list, for [candidates](#nvd-candidates); needs `nvd` and `osv-maven`, and `cvelist` for the commits the CNAs' records cite | about 4,500 commits from github.com, half an hour or more the first time: 50-90 MB download, 2.2 MB on disk |

Groups: `vulns` (the three OSV datasets and `kev`), `java` (`osv-maven`, `kev`, `maven-hashes`), `all` (these,
`nvd`, `cvelist`, `spring` and `fixes`).
Datasets live in `~/.cache/binwitness/datasets` (`--db-dir`, or `$BINWITNESS_DB`).

Updates are incremental where the publisher allows it. OSV keeps a list of records by modification time,
so an update fetches only the records changed since the previous one. If more than 5,000 records have
changed, or the last full download is a month old, the archive is downloaded again instead; that also
drops records deleted upstream. The KEV catalog and the Spring advisories are small and fetched whole;
spring.io amends advisories without dating the change, so the Spring copy is replaced whenever its
content differs. A `fixes` sync fetches a commit again if what it kept of it is malformed, or if a version before 1.3.0
read it (those read paths git quotes wrong). Of the commits 1.3.0 to 1.3.2 read, 1.3.3 fetches again only
those where it counted a file as main code under a `src/main` directory it no longer counts, such as
`resources` or `webapp`. A nested `src/main/<source directory>/` takes precedence over a top-level
`java/` tree. The Ant layout applies only to paths without a `src` directory. Old matches under `java/`
are corrected when read from the dataset or diff cache, even offline, without a new download. A commit that could not be read (not found, too large) is not fetched again. The commits the CNAs' records cite are read only when
`cvelist` is installed: sync it before `fixes` (`all` does). A sync that brings new records of `osv-maven`,
`nvd` or `cvelist` without syncing `fixes` says how many commits they cite that `fixes` has not read. GitHub limits what one address may fetch: the commits are
read a few at a time, and when GitHub stops answering, the sync keeps what it has and the next one goes
on from there. The Tomcat security pages are read whole at each sync.

NVD publishes one feed per year and a feed of the records modified in the last eight days. The first sync
reads every yearly feed; later ones read only the modified feed, as long as the copy is less than seven
days old, and skip it when its digest has not changed. An older copy is built again from the yearly
feeds. Each feed is checked against the SHA-256 that NVD publishes next to it. A copy stored by version
0.4.3 or earlier lacks the tags NVD gives the fix commits, and is downloaded again in full at the next
sync (about 235 MB); the copy held stays in use until that is done, and whenever there is no connection.

The CVE Program publishes cvelistV5 as a snapshot of every record each midnight, the changes of each day,
and those of each hour since midnight. The first sync of `cvelist` downloads the latest snapshot (about
650 MB) and the hour's changes; later ones
apply the changes of each day the copy lacks (about 5 MB a day) and the latest hour's. The daily changes
are kept for at least seven weeks: a copy more than 40 days behind, or one that lacks a day no longer
published, is downloaded again. Of about 400,000 records, the text is kept only of those that may reach
a Maven package (about 39,000): those OSV attributes, those that name a Maven package or a CPE, those
that name a product a CVE OSV attributes names, and those a vendor's advisory names. Of the others, the
id, the CNA, the dates and the product names are kept. When OSV's attributions make a product known
later, the texts of its records are fetched one by one from the repository, at most 1,000 at each sync;
`db status` says how many are still to fetch. A sync reads the repository's feed of releases first, and
does nothing more when the copy is at the latest one and OSV's attributions have not changed since.

The hash index starts from Trivy's java-db, which is rebuilt every day as one 1 GB file with no incremental
form. After that, each sync applies the additions that Maven Central publishes to its own index every week
or two (10-50 MB each; Central lists several months of them), so the copy stays current without the 1 GB.
The base itself is downloaded again every 180 days (`--hashes-every DAYS`), or with `--full`. If Central
restarts its index, or the copy is older than the additions it still lists, the sync stops and asks for
`--full` instead of starting a 1 GB download on its own.

Maven Central limits how much of its index one address may download. A sync therefore looks for new
additions at most once a week, and saves its progress after each one it applies. If Central answers
that the limit is reached (HTTP 429), the sync stops at once and says when to try again: retrying earlier
only extends the block.

A large file (the OSV archives, the cvelist snapshot, the hash base) is fetched in pieces of 8 MB over four
connections when its server sends ranges: one connection is often held far below what the line gives, and
a slow one then holds up a piece, not the file. Once no piece is left to start, a free connection fetches
the rest of a piece going at under half the typical speed a second time, and the piece is taken from
whichever fetch finishes first; the bytes fetched twice stay within one piece. A dropped connection resumes
where it stopped, and a sync
that gives up resumes on the next run, unless the file has changed in between. After HTTP 416 on a resumed
download, binwitness starts over unless the total size in `Content-Range` matches the local file size.
If a sync fails, the copy already installed is kept. Only one `db sync` or `db remove` runs on a directory at a
time; a second one is refused rather than left waiting behind a download that can take an hour on a slow
line.

`scan --lookup` chooses how the datasets are used:

| Mode | Behaviour |
|---|---|
| `auto` (default) | installed datasets first; online services for the rest and for what the datasets do not cover. Without datasets, this is the same as `online` |
| `local` | no network at all: installed datasets, then the response cache. Same as `--offline` |
| `online` | ignore installed datasets. With `--offline`, replays an earlier online scan from the cache exactly |

The datasets cover jar identification by hash, vulnerability matching and the KEV flag. Some lookups
still need the network or a cached answer from an earlier online scan: the checksum Maven Central
publishes for a jar the hash index does not list, licenses that the artifact itself does not state, the
entry-by-entry comparison of rebuilt jars with their published originals, `--class-search`, and vendored
JavaScript files. In `local` mode, what is neither in a dataset nor in the cache is left out and counted
in a warning; a jar that stays unidentified for that reason says so, since an online scan may identify it.

With the hash index installed, a jar it lists is named from the jar and the index alone, never from
deps.dev or the cache, so a `local` scan names a jar the same way whatever the cache holds, and `auto` names
it as `local` does. A jar the index does not list is looked up on deps.dev, which lists every coordinate of
a file but leaves out classifier jars (`json-lib-2.4-jdk15.jar`), then on Maven Central search. Where the
index lists only a republication and the jar carries no clue to the original that the index bears out, a
`local` and an `online` scan can still differ in a component's name: an `online` scan does not read the
index to identify jars, and deps.dev lists the other coordinates.

The result records which local datasets were read and how current they were (`data_sources.local`),
also in an `online` scan, whose candidates come from them; where the findings came from is `options.lookup`.
Datasets last synced more than seven days ago produce a warning, one line for all of them.

Each dataset is downloaded by your machine directly from its publisher, under the publisher's terms: OSV
from Google's public bucket (each record carries the license of the database it comes from), the hash
index from Aqua Security's `trivy-java-db` image on ghcr.io and from Maven Central's index, the KEV catalog
from CISA, the CVE records from NVD's data feeds and the CVE Program's cvelistV5 repository on GitHub,
the Spring advisories from spring.io, the fix commits from github.com and Tomcat's security pages from
tomcat.apache.org. binwitness uses
NVD data but is not endorsed or certified by the NVD.

## Comparing two scans

```
binwitness compare first/ second/ -o comparison
```

For a retest: what a new delivery did about the findings of the one before. Both arguments are a
`binwitness.json` or the directory holding it, written by any 1.x release. The summary goes to the terminal,
and with `-o` everything goes to `comparison.json` and `comparison.csv`. Nothing is looked up. A finding is
matched by its CVE and package, whatever the version, and each gets one status with its reason:

| Status | Meaning |
|---|---|
| `fixed` | the component is at another version that the finding does not affect, or is no longer delivered |
| `remaining` | still found, at the same version or at the new one |
| `new` | not in the old scan: a component or version that was not there, an advisory published since, or something the old scan had not checked |
| `unconfirmed` | not found, but the new scan does not show why: its lookup failed, or the component is gone while its file (or the jar that held it) is there unidentified, a requirement or script names it without a version, some files were not read or not looked up, or the new scan was told to leave out more |
| `no-longer-reported` | the same version is still delivered: the advisories changed, not the delivery |

Options of the two scans that decide what is found (`--exclude`, first-party prefixes, `--class-search` and
so on) are compared as well, and a difference is named, since it can make a finding come or go. When a
component went but its vulnerability is still there in another package (new coordinates, for one), the row of
the old package lists it in `same_vulnerability_in`, and the summary counts such rows.
[NVD candidates](#nvd-candidates) are not compared.

## Cross-checking another scanner

```
binwitness crosscheck out/binwitness.json other-tool.csv -o crosscheck.json
```

The other tool's result can be CycloneDX JSON with a `vulnerabilities` section, or a CSV with the
columns `component,version,vulnerability`. In the CSV, `component` is `group:artifact`, `npm:name`,
`pypi:name` or a purl. A blank vulnerability means the tool identified the component and found nothing.

Only components that both tools identified at the same version are compared. Identification differences
are listed separately. CVE and GHSA identifiers and aliases are matched regardless of case and keep
their original spelling in the report. A CycloneDX component with a null `purl` is skipped with a warning.
A matching range under any coordinate of the same file confirms the finding. Each finding binwitness
did not reproduce receives one class:

| Class | Meaning |
|---|---|
| `confirmed` | GitHub lists this package and version as affected |
| `bundled-module` | the advisory names a module bundled inside this artifact (netty-all, shaded jars) |
| `version-not-affected` | at least one range for the package was readable and none covered the version |
| `range-unreadable` | GitHub lists the package but none of its version ranges could be read |
| `lookup-failed` | the advisory lookup failed or returned an unreadable record |
| `same-project-other-module` | the advisory names a sibling module (`netty-codec-http` reported on `netty-handler`) |
| `other-package` | the advisory names a different package or ecosystem |
| `unattributed` | the upstream advisory names no package (GitHub "unreviewed"); needs a human |
| `no-github-record` / `tool-specific-id` | nothing public to check against |

GitHub's search by CVE finds only advisories that carry the CVE id, and a project's own advisory sometimes
lists it only as related (netty's for HTTP/2 Rapid Reset, CVE-2023-44487). For a Maven finding GitHub does
not attribute to the component, binwitness therefore also reads the OSV advisories of every module of its
groupId: one that affects this version and cites the CVE makes the finding `confirmed`, one for a sibling
module makes it `same-project-other-module`.

When the scan has [candidates](#nvd-candidates), a finding of the other tool that is also a candidate of
this scan for the same component carries the CPE in `candidate_cpe`, and the summary counts them per
class. These are typically the `unattributed` and `no-github-record` ones.

A GitHub token raises the API limit from 60 to 5,000 lookups per hour. binwitness reads it from
`GITHUB_TOKEN`, from `GH_TOKEN` or from `gh auth token`.

## MCP server

`binwitness mcp` lets an AI assistant run scans and read their results through the
[Model Context Protocol](https://modelcontextprotocol.io), over stdio. It needs the optional SDK
(`pipx install "binwitness[mcp]"`, or `pip install "binwitness[mcp]"`).

```
binwitness mcp --root ~/deliveries --lookup local
```

| Option | Purpose |
|---|---|
| `--root DIR` | a directory whose files the assistant may scan or cross-check (repeatable). Paths are resolved, symbolic links included, and must lie inside one. Without a root, only results opened by path can be read |
| `--lookup auto\|local\|online` | the most a scan may use; a tool call can ask for less, never more. With `local`, nothing leaves the machine and `crosscheck` is not offered. Default `auto` |
| `--allow-class-search` | let scans use `--class-search`, which sends class names (off by default) |
| `--code-access none\|library\|masked\|full` | how much bytecode, configuration and local-fact detail the MCP server may return to the client; a tool call may ask for less, never more. Default `none` (no bytecode or configuration leaves the server). Non-`none` servers pass `--keep-code` automatically on `start_scan` |
| `--results DIR` | where scans are written (default `~/.local/share/binwitness/scans`, on Windows `%LOCALAPPDATA%\binwitness\scans`) |
| `--cache-dir`, `--db-dir`, `--maven-mirror`, `--maven-repo`, `--workers`, `--max-age` | as for `scan` |

Claude Code:

```
claude mcp add binwitness -- binwitness mcp --root /home/me/deliveries --lookup local
```

Claude Desktop, Cursor and other clients configured with an `mcpServers` JSON file take the same command:

```json
{
  "mcpServers": {
    "binwitness": {
      "command": "binwitness",
      "args": ["mcp", "--root", "/home/me/deliveries", "--lookup", "local"]
    }
  }
}
```

| Tool | What it does | Sends |
|---|---|---|
| `start_scan` | scans files under a root in a separate `binwitness scan` process and returns a scan id at once; one scan at a time | what `scan` sends at the lookup level chosen |
| `scan_status` | running (elapsed time, last progress line), finished, failed (the end of the log), or `unreadable` with the `job.json` error | nothing |
| `open_result` | registers a `binwitness.json` made earlier and gives its overview | nothing |
| `list_scans` | scans in the results directory and results opened in this session. A damaged `job.json` marks only its own scan `unreadable` | nothing |
| `overview` | counts, the worst findings with advice, upgrade verdicts, license families and candidate counts by evidence and corroboration | nothing |
| `list_components` | one line per component, filtered by text, severity, ecosystem, license family or verdict; 20 per page, at most 100 | nothing |
| `list_unidentified` | unidentified jars with the reason, manifest `hint` (also in `declared`), `embedded_coordinates` and any `same_content_as` matches | nothing |
| `get_component` | one component by purl or by its full name: evidence, files, findings with fixed versions and advice, upgrade advice, what brings an npm package in; locations on request. A part of a name gets the names that contain it, never one of them as the answer | nothing |
| `get_vulnerability` | one finding with its OSV record: details, ranges, references, plus any recorded `reviews` | the advisory id to OSV, when the local datasets lack the record and lookups are allowed |
| `upgrade_plan` | steps, worst first: remove, upgrade, replace, or change the host of bundled components; each says what it clears, what remains, its caveats and, for an npm package, what brings it in. A release family is one step; its `per_member` lists the members with a target of their own or findings left | nothing |
| `list_candidates` | the scan's [NVD candidates](#nvd-candidates), those with an unflagged component first, then worst first, filtered by text (component, CPE or the product a CNA's record names), severity, or without the disputed ones | nothing |
| `get_candidate` | one candidate: the NVD record as of the last sync, or the CNA's where NVD has given no CPE (status, description, CVSS, CWE, references, the CNA and its dates), the components it reaches with the version range and whose it is, each one's flags, how each CPE was learned, and what to check before taking it as a finding | nothing |
| `crosscheck` | classifies another scanner's export against a scan and saves the full report | what `crosscheck` sends; not offered with `--lookup local` |
| `get_chain` | the reachability chain for one finding and component, with class metadata and edge reasons (scrubbed at `masked`) | nothing |
| `get_class` | disassembled class outline (fields, annotations and method signatures, no method bodies); obeys `--code-access` | nothing |
| `get_method` | disassembled bytecode of one method (bounded, paginated by instruction offset); obeys `--code-access` | nothing |
| `list_resources` | application configuration files captured in the code store (`masked` and `full` only; non-well-known paths are masked at `masked`) | nothing |
| `read_resource` | read one configuration file from the code store (structure and allowlisted values at `masked`, raw at `full`) | nothing |
| `get_facts` | run fixed local predicates over the code store and return boolean verdicts with stable ids (`F1`, `F2`, …) — never raw keys or accepted prefixes | nothing |
| `record_review` | append a model-authored review (`call`, `input`, `config` or `other`; `yes`, `no` or `unsure`) with verified evidence to `<scan dir>/reviews.json` | nothing |
| `list_reviews` | list recorded reviews for a scan, filtered by finding, component, aspect or verdict | nothing |

### Code access, local facts, reviews and disclosure log

By default (`--code-access none`) the MCP server never returns bytecode, configuration files or local facts. Raising `--code-access` lets an assistant follow a reachability chain into the disassembled bytecode and check whether a finding's flawed method is actually called or configured:

| Level | What the client can read |
|---|---|
| `none` | default — metadata, findings, candidates and reachability summaries only; no code, resources or local facts |
| `library` | disassembled classes of identified third-party libraries on Maven Central (public code only) plus library-level facts (`get_facts` omits application method names) |
| `masked` | `library` plus application classes **on a reachability chain**, application configuration files and `get_facts`, with application names, first-party coordinates, unidentified jar names, strings, large numbers and byte-array initialisers replaced by deterministic tokens (`C<n>`, `m<n>`, `f<n>`, `P<n>`, `J<n>.ext`, `R<n>.ext`, `K<n>`, `<string:KIND>`, `<number>`, `<bytes:N>`). Every existing tool's output is scrubbed with the same map |
| `full` | raw disassembly of every class and every configuration resource in the code store, plus raw fact locations |

Code inspection reads `<scan dir>/code/` created by `binwitness scan --keep-code` (enabled automatically by `start_scan` when the server runs with `--code-access` other than `none`). Code access treats a jar as public library code only when its bytes match a published artifact (`identical`, `repackaged`, or `same-artifact`); a scan that could not check (`--offline`, `--lookup=local` without synced datasets, or failed lookups) masks such jars at `masked` and refuses them at `library` rather than exposing them. At `--code-access masked`, opening an older scan without a code store withholds chain and entry-class names rather than risking an unmasked leak.

- **Local facts (`get_facts`)** run fixed predicates locally over the code store without sending secrets to the client: `shiro_cipher_key` checks whether a configured Shiro remember-me key matches any of 22 well-known public keys (reporting only `found` and `matches_public_key`, never the key bytes), `log4j_lookups` checks `log4j2.formatMsgNoLookups` / `%m{nolookups}` in configuration (noting that JVM flags and environment variables are outside the archive), `jackson_default_typing` finds `ObjectMapper.enableDefaultTyping` / `activateDefaultTyping`, and `fastjson_autotype` finds `ParserConfig.setAutoTypeSupport` and counts `addAccept` calls without exposing accepted prefixes.
- **Reviews (`record_review` / `list_reviews`)** are appended atomically to `<scan dir>/reviews.json` (`format: 1`). Every `yes` or `no` verdict must cite at least one evidence item (`{class, method[, descriptor, at]}`, `{fact}` or `{resource, line}`) that exists in the scan and is permitted at the call's effective access level. Reviews are stored locally with resolved real names (and scrubbed again when served by a `masked` server). They never modify binwitness's reachability labels or finding counts; `list_reviews` and `get_vulnerability` show them alongside the finding.
- **Disclosure log (`<scan dir>/disclosures.jsonl`)** records one local JSONL line every time `get_chain`, `get_class`, `get_method`, `list_resources`, `read_resource` or `get_facts` returns code, resources or facts: UTC `time`, `tool`, effective `access` and `server_access`, the disclosed `items` in their real names (class, method, resource path or fact ids), and `characters` returned. It is never sent anywhere.

Every answer about a result starts with `coverage`: whether every lookup succeeded, what was not
identified or not checked, which lookups were off, the data sources and their dates, the binwitness
version that scanned and the one serving. It also states what the result cannot say: a component without
findings has no advisory in the data used as of its date, which is not evidence that it has no flaws, and
that a finding's reachability annotation answers only whether application classes can call the affected
classes, with what it rests on and leaves out (`coverage.reachability`, whose `completeness` counts the
pairs not analysed, those whose fix commits were partly unread, those with targets or applications not
searched, and the class files and other files that could not be read):
no path found is not evidence that a flaw cannot be exploited. A worst finding that affects several
components names the one its reachability answer is of (`reachability_component`). The upgrade plan adds that compatibility with the application is not
checked, that a Maven dependency's version is often set by a BOM or parent POM, and that an npm package
may be a dependency of a dependency. Candidates are presented as leads for review, kept out of finding
counts, with the points to check when an assistant gives a first judgment of one. Lists are paged and file locations are counted, not listed, unless
asked for, so that answers fit an assistant's context.

## What leaves your machine

binwitness sends the following to public services:

- SHA-1 hashes of jars, and SHA-256 hashes of JavaScript files that may be copied libraries (the project's
  own plain sources and build configuration are not looked up)
- component coordinates and versions
- CVE identifiers
- for upgrade advice, the names of vulnerable packages: to OSV for all of their advisories, and to Maven
  Central, the `--maven-repo` repositories, the npm registry or PyPI for their published versions
- for [reachability](#reachability), the GitHub commits and pull requests that the findings' advisories
  cite, to read which classes each fix changed, unless the local `fixes` dataset holds them as this
  version reads them. These are public
  URLs taken from the advisories; nothing of the delivery's code is sent. `--no-reachability` turns it off
- with `--class-search` only: one fully qualified class name for each jar that nothing else identified,
  and the coordinates its file name and manifest suggest. Classes under `--first-party-group` prefixes are never sent. An unidentified jar may be private code,
  so its class name can reveal a package name. Leave the option off when that matters.

It never uploads file contents. First-party jars are not looked up. With `--maven-mirror`, requests for
Maven Central files go to the mirror instead, so its operator sees which coordinates you checked. The
operators of `--maven-repo` repositories see the coordinates asked of them in the same way. With
`--lookup local` nothing is sent at all. The MCP server sends only what the scans and tools it runs send to public services: the code, resource, fact and review tools make no network requests and read only the local `<scan dir>/code/` store. What the MCP server returns **to the connected MCP client** (and therefore to whatever model provider that client calls) depends on `--code-access` (default `none`, which returns no bytecode or configuration); every disclosure of code, resources or facts is logged locally in `<scan dir>/disclosures.jsonl`. `binwitness db sync` only downloads public datasets and sends nothing about your files. To
scan a machine with no internet access, copy the dataset directory and, optionally, the response cache
(`--cache-dir`, default `~/.cache/binwitness`) from a connected one.

| Service | Used for |
|---|---|
| [deps.dev](https://deps.dev) | jar hash to coordinates; licenses |
| [Maven Central](https://central.sonatype.com) | hash search fallback; published checksums; POM licenses and dependencies; `--class-search`; version lists for upgrade advice; the modules of a groupId for `crosscheck`; for candidates, POMs that tell a relocation or a packaging and the file listings of other modules' jars |
| repositories given with `--maven-repo` | checksums, jar directories, POM licenses and dependencies, and version lists of releases Central does not have |
| [OSV.dev](https://osv.dev) | vulnerabilities (GitHub Security Advisories and others); all advisories of a vulnerable package, for upgrade advice |
| [npm registry](https://www.npmjs.com) | published versions of vulnerable npm packages, for upgrade advice, and of packages a JavaScript file matched |
| [PyPI](https://pypi.org) | published versions of vulnerable Python packages, for upgrade advice |
| [jsDelivr](https://www.jsdelivr.com) | JavaScript file hashes; file lists of the releases next to a match |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | known exploited flag |
| [OSV data bucket](https://google.github.io/osv.dev/data/) | `db sync` of the OSV datasets |
| [ghcr.io](https://github.com/aquasecurity/trivy-java-db) | `db sync` of the Maven Central hash index |
| [Maven Central index](https://repo1.maven.org/maven2/.index/) | `db sync`: weekly additions to the hash index |
| [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds) | `db sync` of the `nvd` dataset |
| [Spring security advisories](https://spring.io/security) | `db sync` of the `spring` dataset |
| [cvelistV5](https://github.com/CVEProject/cvelistV5) | `db sync` of the `cvelist` dataset: snapshots and changes from github.com, single records from raw.githubusercontent.com |
| [GitHub commits](https://github.com) | `db sync` of the `fixes` dataset: the diff of each commit a candidate's record or Tomcat's security pages cite; in a scan, for reachability, the diff of each commit or pull request a finding's advisories cite |
| [Apache Tomcat security pages](https://tomcat.apache.org/security.html) | `db sync` of the `fixes` dataset: the commits each lists for a CVE |
| [GitHub advisories](https://github.com/advisories) | `crosscheck` only |

## Limitations

These limits are deliberate, so read them before relying on a result:

- **Local matching uses binwitness's version ordering.** Advisory ranges in a local dataset are
  evaluated by binwitness's implementation of Maven and semver ordering, the online API by OSV's own.
  For events at the same version, binwitness applies `fixed`, then `introduced`, then `last_affected`.
  A finite `limit` is exclusive. In Maven versions, `Final`, `GA` and `RELEASE` are padding, and `a`, `b`
  and `m` denote pre-release stages only immediately before a digit. Unusual version strings can compare
  differently online.
- **Advisory coverage is that of OSV.** An advisory that names no package (GitHub "unreviewed",
  NVD-only CPE records) cannot be matched to a component, and is at most a
  [candidate](#nvd-candidates) for a component whose CPE or product name could be learned. Vendor-private
  and national vulnerability databases are not consulted. Treat counts as a lower bound. `crosscheck`
  against a commercial tool's output is the practical way to see what such a database adds.
- **Candidates are read from the records' words.** The text and fields of a record are matched, not
  understood, and some readings are known to fail. Languages are read from the description only, not from
  the package name or repository a CNA's record gives, and a language written in lower case counts only in
  a list of bindings. Names written like classes that are not Java classes (TLS messages, native
  functions) are taken for classes the jar lacks: in the delivery of about 1,100 jars above, 8 pairs of two
  records on builds of netty-tcnative are flagged so, although the records name that package. A class
  the fix changed may have had another name in an older version, so a pair on an old
  version can be flagged although the flaw is there; a fix that changed no Java code flags nothing; and a
  commit that merges many changes is read whole as the fix. The other way round, a pair on an old version
  is not flagged when its classes are there but the code the fix changed is not yet (hutool's `StrSplitter`
  before it used `PatternFinder`), or when the record cites no commit and names, besides the class the flaw
  is in, classes that older versions hold as well (netty's `SslClientHelloHandler`, which 4.1.29 lacks):
  members of classes are not compared.
- **Identification needs a published artifact or a declaration.** A private build, a fork or a relocated
  copy of a library with no `pom.properties` stays unidentified, unless the same delivery also carries a
  copy that was identified (or `--class-search` finds it). A release that only another repository
  publishes (a milestone, a vendor's own build) needs `--maven-repo`. Each unidentified jar states why and
  shows what its manifest or file name suggests (`hint`), unverified. Classes shaded without their
  `pom.properties` are not recognised; binwitness does no bytecode or source fingerprinting. Content
  matching compares CRC-32 values. It catches rebuilds and ordinary edits, not a deliberately forged
  collision. Jars that hold only a manifest, a license and a notice (Spring Boot starters) look alike
  across artifacts; they are never matched by content and are reported as holding no code. Classifier jars (`-linux-x86_64`) are compared only with the main artifact.
- **Upgrade advice is about advisories, not compatibility.** It says which published version is outside
  the package's advisories in OSV. Whether the application builds and runs with it, and whether the version
  is set by a BOM, a parent POM or another package, are not assessed, and no finding is weighed by its
  reachability. A version published after the version list was read is not considered.
- **Reachability is a search of classes, not of methods.** A chain means that each class on it refers to
  the next, not that the flawed method is called: an application that calls one method of a library class
  reaches all of that class, and through it what the class refers to. Paths are therefore far more common
  than calls of the flawed code: in a Spring web application of 24 jars, 7 entry classes reach 5,861 of its
  10,224 classes. Whether an attacker's input reaches the code, and whether configuration and the
  environment allow the flaw, are not judged at all, and what the search does not follow is listed under
  [Reachability](#reachability). A finding whose fix changed no class the jar holds, and whose advisory
  names none, is not analysed. Only Java is analysed. A search of methods, which would narrow the paths,
  is a direction for later versions.
- **Reachability has known gaps, to be closed in a later version.** When two components
  hold a class of the same name that is a target, a step to it is credited to the component of the
  finding at hand, and which copy is loaded is not judged. Classes and service files under
  `META-INF/versions/` are included even when the manifest lacks `Multi-Release: true` or the runtime
  would ignore those entries. A line of a service file naming a class whose name holds a combining mark
  or a currency sign other than `$` names no class here, where Java would load it. A record of an `nvd`
  dataset synced before 1.3.0 may lack the pull requests NVD tags as the patch until a sync by 1.3.0 or later
  writes it again (when NVD changes it); `binwitness db sync nvd --full` downloads the dataset again
  (about 235 MB) to write them all. The [NVD candidates](#nvd-candidates) take the classes a fix changed
  from the `fixes` dataset as it stands: until `db sync fixes` reads again the commits an earlier version
  read, those of a diff that quotes a path may rest on that version's wrong reading.
- **Front-end bundles are opaque.** Code that webpack or rollup merged into chunks cannot be matched by
  hash. Ship the lockfile, or the `node_modules` the build used, alongside the bundle. Banner comments
  give only partial coverage. Recognised bundles are counted apart (`bundled_scripts`) so that they are not
  taken for unknown libraries.
- **Ecosystems: Java (Maven), JavaScript (npm) and Python (PyPI).** OS packages, Go, .NET and native
  libraries are out of scope; use Trivy or Syft for an image's OS layer. Their dependency files are named in a
  warning. JDK/JRE runtime jars are skipped.
- **Python support covers packages, not files.** A package is what a lock file, a requirements file or its
  installed metadata says it is (`declared`): installed files are not compared with the published ones, and
  code copied into a project is not recognised. NVD candidates are not looked for in Python packages, and
  their findings' reachability is not analysed. There is no option for your own packages: a private one
  listed like any other is looked up by name and version.
- **The dependency graph is what the POMs declare.** Dependencies a parent POM or a profile adds are not
  followed, nor what a build resolved beyond its POM (Gradle module metadata, shading). A groupId left to a
  property the POM does not define is matched by artifactId only when one jar delivered with it has that
  artifactId. Jars loose in a scanned directory are delivered together, so a directory holding several
  applications is linked across them. With `--lookup local` or `--offline`, published POMs are read only
  from the cache. npm and Python packages have no edges; for npm packages with findings, [what brings them
  in](#what-brings-an-npm-package-in) is told apart from the graph.
- **Unusual licenses need a human.** Separate license entries are alternatives. If a single declaration
  has leftover text or unmatched parentheses, binwitness uses the most restrictive license it recognizes
  in the full text, or `unknown` if it recognizes none.
- **Scanning speed depends on the network.** A cold-cache scan is almost entirely waiting for lookups: a
  war with 190 jars takes about three minutes, a delivery with a thousand jars roughly a quarter of an hour.
  A connection not made within 10 seconds, or a request that stalls for 30, name lookup included, is
  abandoned and retried. Maven Central's search service, which `--class-search` relies on, holds some
  requests for up to a minute before it answers; binwitness sends it two at a time and asks again after
  8 seconds. A rerun from cache takes seconds, and common libraries looked up for one delivery are already
  cached for the next.
- **Online services can be down or rate-limited.** Failed lookups are retried with backoff for about a
  minute and then recorded as warnings, so a scan does not fail outright. The result is then marked
  `INCOMPLETE`, and `--fail-on` exits with status 4 rather than 0.
- **Masking is renaming, not anonymisation.** `--code-access masked` replaces application identifiers,
  strings, large numbers, byte-array initialisers and non-framework configuration keys, but class
  relationships, control flow and calls into public library APIs still convey structural information about
  what the application does.
- **Rule-based masking can miss a secret split across constants or built at run time.** A credential or
  internal value constructed from small integers, character codes, allowlisted short tokens or runtime
  concatenation may pass through the bytecode or configuration rules intact.
- **`masked` loses accuracy compared to raw code.** With business names, strings and configuration values
  removed, an assistant reading masked code has less context for judging whether user input reaches a sink
  or whether a safeguard applies, and may misread a path or need to record `unsure`.
- **The public Shiro key list is short, and "not listed" does not mean safe.** `get_facts` checks
  `shiro_cipher_key` against 22 widely circulated public keys only. A custom key that is weak, hardcoded
  in a shared repository or otherwise leaked is reported as `matches_public_key: false`, which is not
  evidence that the key is protected.
- **Reviews are the model's opinion, not binwitness's.** Even when backed by verified bytecode, resource
  or fact references, a review recorded via `record_review` reflects the assistant's judgment and can be
  wrong. Reviews never alter binwitness's finding counts or reachability labels.

## Versioning

From 1.0.0, binwitness follows [semantic versioning](https://semver.org) for what a script, a CI job or
an MCP client relies on: the commands and options of the CLI and its exit statuses; the files a scan writes,
the fields of `binwitness.json` and the columns of the CSV files; the names of the datasets; the MCP tools
and their parameters. A minor release may add options, fields, columns and tools; only a major release
removes or renames one, or changes what it means. Results written by an earlier 1.x release open in any
later one.

What a scan finds is not part of that promise. Findings follow OSV and the other sources as of the scan,
and how candidates are reached, left out and flagged may change in any release, since they are leads for
review; the release notes say what changed and why.

## Development

```
pip install -e ".[test,mcp]"
pytest
```

Tests build their own archives and answer network calls from scripted responses; they never touch the
internet. The MCP tests skip themselves when the SDK is not installed; one of them starts `binwitness mcp`
over stdio and runs a scan through it.

## License

Apache-2.0
