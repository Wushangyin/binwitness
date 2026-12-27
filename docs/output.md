# Output

[README](../README.md) · **English** · [简体中文](zh-CN/output.md)

## The terminal summary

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
commons-collections 3.2.1, mybatis 3.4.6 and netty-all 4.1.54.Final. The scan finds 34 components in them: the
27 modules bundled in netty-all, plus ognl and javassist, which are shaded into mybatis. None of the
advisories filed against `netty-all` itself affects 4.1.54; its modules carry 71.

The summary names the worst findings first (malicious, known exploited, critical, high); `vulnerabilities.csv`
has all of them. A finding that affects development dependencies alone is marked `[dev only]` and comes after
the others of its severity; it is counted like any other, and `--fail-on` heeds it unless
`--fail-on-ignore-dev` is given. One that affects only components known by a [version number left
behind](scanning.md#version-numbers-left-behind) is marked `[trace]` and comes after the better founded ones.

Each finding comes with the nearest published release outside every advisory of its package: jackson-databind
2.18.11, not the 2.9.10.1 that fixes the first of its findings, since dozens of later advisories cover
2.9.10.1 too (see [Upgrade advice](upgrades.md)).

The jars are libraries only: there is no application code to search from, so the
[reachability](reachability.md) of each finding is not analysed, and the summary says so.

The two candidates are NVD records that no advisory attributes to a package; they need the local `nvd`
dataset, and without it the summary says they were not checked (see [NVD candidates](candidates.md)).

(Counts are from October 2026 data; they grow as advisories are published.)

## Files

### `binwitness.json`

Everything: components with evidence, locations, file hashes, published-artifact comparison, other coordinates
of the same file, licenses, vulnerabilities with the [reachability](reachability.md) of each affected
component, upgrade advice; first-party and unidentified files; warnings; data sources with fetch times. `identity` is a random value
that tells one scan from the next into the same directory, and `script_files` has the SHA-256 of the scripts that components were
recognised in.

### `sbom.cdx.json`

CycloneDX 1.5 SBOM with vulnerabilities, identity evidence, occurrences and the [dependency
graph](#dependency-graph).

A component found in several different files has one entry per file, each with its hashes; first-party and
unidentified jars are `file` components with their hashes.

Recognized SPDX expressions go in `expression`. Other declarations retain their text in `license.name`.
Licenses identified by name use `license.id` when available. `metadata.component` describes what was scanned.

A vulnerability's reachability is a `binwitness:reachability` property, not a VEX `analysis`: "no path found"
is not "not affected".

What the scan did not check is a `binwitness:incomplete` property of `metadata`, one for each entry of the summary's
`INCOMPLETE`, `NOT COVERED`, `MISSING` and `NO VERSION` lines, one for the jars that could not be identified, one for the
[packed scripts](scanning.md#vendored-javascript-files) whose contents are not known and one for `--no-vulns`. A complete scan has none.

### `sbom.spdx.json`

SPDX 2.3 SBOM with the same packages, one per input and per file, each with its checksums, purl and declared
license.

`CONTAINS` follows where each was found (a jar in a war, a library shaded into the jar it is in), `DEPENDS_ON`
the dependency graph. Vulnerabilities are `SECURITY` references to OSV on the packages they affect.

Declarations keep explicit GPL, LGPL and AGPL `-only` and `-or-later` identifiers and recognized `WITH`
exceptions. Unrecognized declarations use a `LicenseRef-` that carries the original text.

What the scan did not check is in the document's `comment`, which then starts with `Not complete:`. The comment of a
package whose vulnerabilities could not be looked up says so.

### `components.csv` and `vulnerabilities.csv`

The components and the vulnerabilities in spreadsheet form, UTF-8 with a byte order mark so that Excel reads
non-ASCII paths correctly.

The last four columns of `components.csv` are the upgrade advice, the release family, [what brings a
package in](#what-brings-a-package-in) and `vulnerabilities as a product`; for a family member the advice is the family's, with
its own in parentheses. The last one is filled in only for the application that was delivered, when its [vulnerabilities as a
product](candidates.md#the-application-itself---product) were not checked. An application that is no component gets a row of
its own for that, with the ecosystem `APPLICATION`.

The records of a [product that you named](candidates.md#the-application-itself---product) are rows of `vulnerabilities.csv` too,
with `product named by the user` in `affects`.

The last two columns of `vulnerabilities.csv` are the reachability of each affected component, in one line,
and whether the finding affects development dependencies alone.

Where the vulnerabilities of a component were not looked up, a count in `components.csv` is blank instead of 0. When
the scan did not check everything, the last row of `vulnerabilities.csv` has the id `INCOMPLETE` and names in `summary`
what was not checked, so that a table without findings is not taken for a clean one.

A cell that a spreadsheet would run as a formula (a file named `=cmd…jar`) is written with a leading
apostrophe.

### `candidates.csv`

The [NVD candidates](candidates.md), one row per record and component. When candidates were not looked for, a
single row says why.

### `project-files.json`

Written for a scanned directory: digests by which binwitness knows the project's files again when a [review cites
them](mcp.md#files-that-are-as-they-were-scanned). Keep it beside `binwitness.json`; without it such evidence is
marked `unconfirmed`. It holds no name and no path in plain text, but [names can be
guessed](limitations.md#evidence-from-project-files-vouches-for-those-files-alone) from it, so treat it like the
result.

### `reviews.json` and `reviews.csv`

A scan does not write these. An assistant's [reviews](mcp.md#reviews) are kept in `reviews.json` beside
`binwitness.json`, and `binwitness reviews out -o DIR` makes a table of them. A later scan into the same directory leaves them
there; the table then says of each whether [what it cites is still the same](mcp.md#after-a-later-scan).

## Incomplete results

When a lookup fails (a service is down, or `--offline` finds nothing cached) or a file cannot be read, the summary has
an `INCOMPLETE` line saying what was not checked, `summary.incomplete` in `binwitness.json` counts it, and each
component whose vulnerabilities were not looked up has `vulnerabilities_checked: false`. No vulnerabilities there means
"not checked", not "none". The SBOMs and the tables say so as well, each in the way described above.

An answer that is not what was asked for is a failed lookup too, whatever its status: a proxy's login page in place of
a version list, a record cut short. It is not kept in the cache.

`files_not_read` counts archives, images and installed packages that could not be read: damaged or encrypted, an image
without one of its layers, a rar or 7z when no program that extracts it is installed, a likely decompression bomb.
`lockfiles_not_read` counts lock files read in part or not at all: cut short, with the marks of a merge conflict, in a
format that is not known. What could be read of them is in the result, and a warning names the file and the reason.
`not_read` lists the files of both kinds. A lock file that was read and lists no package of the registry is in
`lockfiles_without_packages` instead. What `--exclude` leaves out is not counted. `requirements_not_looked_up` counts the
packages of [requirements files](scanning.md#requirements-files) of which it could not be asked what they bring in; it does
not change the status of `--fail-on`.

A `NOT COVERED` line names the projects whose dependencies are not in the result at all: a back end that was not
built, a front end without a lock file, an ecosystem binwitness does not read. See [dependency files that are not
read](scanning.md#dependency-files-that-are-not-read). [Python packages without
metadata](scanning.md#python-packages-without-metadata) have a line of their own.

A `MISSING` line names packages that projects ask for and that their lock file or `node_modules` does not have, or only in
versions that the project does not accept, and how many they are: a lock file that was not made again after the project
changed, a `node_modules` that came in part, or a [requirements file](scanning.md#requirements-files) that names only what the
project itself uses. They are not in the result in that version. `missing_dependencies` has them by file, each with the range that is asked for.

A `NO VERSION` line counts what is known by name only and was therefore not looked up: requirements without an exact
version, unless the package is in the result from the same project or one above it; scripts of a package whose version
could not be told; packages that come from a repository or an archive instead of the registry. It does not change the
exit status, nor do `NOT COVERED` and `MISSING`.

A `NOT KNOWN` line counts the [packed scripts](scanning.md#vendored-javascript-files) whose contents nothing in the
delivery tells. It does not change the exit status either. Jars that could not be identified are on the summary's `jars` line, and the
other outputs name them where they say what was not checked.

The same goes for a record of the local OSV copy that is not read as affecting the version in use but lists
the versions it affects in a form that cannot be read (a version that is not text, a range without its events
or without an `introduced` event, an entry of the package with neither versions nor a version range): it
cannot be read as leaving that version out, so the package is not checked. An entry that gives commits instead does not count,
as osv.dev does not find it by a version either, nor one of a record whose alias states the versions.

If OSV repeats a page token, the scan keeps findings already read and marks the lookup incomplete. Upgrade
advice needs all pages of the package's advisories.

## Severity and merging

Severity comes from the advisory where it states one (GitHub's rating). Otherwise it is computed from the CVSS
v3 vector. Records from the OpenSSF malicious-packages feed count as critical.

Findings are merged by CVE, so a GHSA and its CVE are counted once.

A finding is `malicious` when any record merged into it comes from the malicious-packages feed; each component
under `affects` has a `malicious` of its own, which upgrade advice and the summary go by, so that a package
that only shares the CVE with a malicious one is not taken for one.

Each finding lists the fixed versions per component and the date CISA added it to the Known Exploited
Vulnerabilities catalog, if it is there.

## Licenses

Licenses are taken from the artifact first: the embedded `pom.xml`, the `Bundle-License` header or a LICENSE
file, read in full so that exceptions appended after a GPL text are seen. When the artifact has none,
binwitness uses the registry (deps.dev) and then the published POM, including its parents.

For a library merged into another jar, the registry goes first. When it has no answer, as in an offline scan, the license is
the one in the `pom.xml` that came along with the library. That file has to state the coordinate of the `pom.properties`
beside it, and the copies in the delivery must not state different licenses, or one that binwitness does not recognize. The
source is then `pom.xml in the jar it is merged into`.

Licenses are grouped into families: `permissive`, `weak-copyleft`, `copyleft-with-exception`,
`strong-copyleft`, `source-available`, `unknown`.

Names are given as SPDX ids, with the version the text states (`The Apache Software License, Version 2.0` is
`Apache-2.0`, `New BSD License` is `BSD-3-Clause`). A name that does not say which version or variant, such as
a bare `BSD`, is kept as it is. A GPL text that says neither "only" nor "or later" keeps SPDX's older id
(`GPL-2.0`, `GPL-2.0-with-classpath-exception`), which claims no more than the text does.

## Dependency graph

Each jar's dependencies are those its own POM declares (`META-INF/maven/.../pom.xml`). A jar that carries
none, such as a Gradle build, takes those of the POM published with it, if the file is the published one. A
dependency is linked to a jar delivered with the one that declares it: in the same innermost archive (a war, a
distribution zip), the same container image or the same scanned directory, or carried inside it (a Spring Boot
jar's `BOOT-INF/lib`).

It is matched by groupId and artifactId; versions are not compared, since the version delivered is the one the
build chose. Test dependencies are left out; provided and optional ones count when the delivery carries them
anyway.

In `binwitness.json`, `depends_on` on each component and first-party or unidentified jar lists what it depends
on, by purl (`file:<sha1>` for a jar without one). `[]` means none of its dependencies is delivered, `null`
that they are not known.

`summary.dependencies` counts where they were read from. The SBOMs carry the same graph: `dependencies` in
CycloneDX, `DEPENDS_ON` in SPDX. A jar whose dependencies are not known has no entry there, and each input
depends on the jars in it that no other jar there depends on.

<a id="what-brings-an-npm-package-in"></a>

## What brings a package in

Most vulnerable npm and Python packages are not dependencies of the project but of its dependencies, so the
version to change is somebody else's. For each of them with findings, binwitness reads from the lock file, or for
Python from the environment, who requires it, in which range, and by which way the project's own dependencies
lead to it:

```
  high     CVE-2022-24999       qs 6.7.0, upgrade to 6.16.1, brought in by express@4.17.1
```

`introduced_by` on the component in `binwitness.json` has one entry per lock file (`lockfile`) or environment
(`environment`). Requirements files that take in one another with `-r` are installed together: the entry names the others in
`installed_with`, and is about what is in all of them. Each has `direct` (whether the project requires the package itself; `null` when the files do not tell),
`required_by` (each package that requires it and the range it declares, `package: null` for the project), and `paths`, a shortest way from each
of the project's dependencies that leads to it, those of runtime dependencies first: ten at most, with their
number in `paths_total`. Where other packages bring it too, by a way that is not among these, `through` names them, and those that bring it only with an extra, when it is not known which extras were asked for. A range that is an address is shown without its user, password and query. The upgrade
advice says what follows for its target:

| Caveat | Meaning |
|---|---|
| `within-ranges` | everything that requires the package takes the target, and every copy found is one that `introduced_by` covers: the package can be updated alone, with the command given (`npm update qs`, `uv lock --upgrade-package jinja2`) |
| `held-by-range` | something declares a range that leaves the target out, and the caveat names it: upgrade that, or pin the target with `overrides` or `resolutions` (uv and pdm have settings of their own for it). When the project's own `overrides` or `resolutions` hold the package back, the caveat names those |
| `embedded-in-host` | the copy came inside another package's archive (`npm` itself ships its dependencies so): only a release of that package changes it |

### npm

npm lock files of version 2 and 3, pnpm's and those of yarn 2 and later state what the project requires; for
npm's version 1 and yarn 1 it is read from the `package.json` beside them and in the workspaces it names.
Without one, `required_by` is still given. What the project sets a package to in `overrides` (npm) or
`resolutions` (yarn) is in the root `package.json` alone, and in `overrides` of the entry.

pnpm does not record the ranges its packages declare, so for a package behind another one neither range caveat
is given.

### Python

| Read from | What it states |
|---|---|
| `poetry.lock`, `pdm.lock` | who requires what, with ranges; what the project requires is in the `pyproject.toml` beside it |
| `uv.lock` | who requires what, the project included; the ranges of the packages come from their metadata |
| `requirements*.txt` written by pip-compile or uv | who requires what, in its `# via` comments; ranges as for uv |
| `Pipfile.lock`, `pylock.toml`, other `requirements*.txt` | versions alone; who requires what comes from the packages' metadata |
| installed packages | the metadata installed with them, and whether each was asked for by name when pip recorded it |

The metadata of a published version is read from PyPI, for the upgrade advice only. A package whose requirements
could not be had, because it is published as source alone, is not on PyPI or was scanned with `--offline`, is
counted in `requirements_unknown`: one more of them may require the package, so `within-ranges` is not given.

A requirement that counts only under a condition the files do not settle, such as an operating system, has the
condition in `when`. In an environment, or a list without its project's file, a package that nothing else there
requires is taken for one the project asked for, unless the requirements of some are not known: `direct` is then
`null`.

In both ecosystems, whether a later release of the package in between takes the target is not looked up.
