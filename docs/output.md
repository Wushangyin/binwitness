# Output

[README](../README.md) · **English** · [简体中文](zh-CN/output.md)

## The terminal summary

```
$ binwitness scan release.zip -o out
walked 1 input(s): 5 distinct jars, 0 npm package entries, 0 Python package entries, 0 distinct scripts
identified jars: 5 of 5
vulnerabilities: 133 distinct across 22 components
candidates: looking for NVD records not attributed to a package, for 34 component(s)
candidates: 2 NVD records not attributed to a package, for 22 components with a learned CPE
upgrade advice: looking for versions to move 22 component(s) with findings to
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

Where something was not looked up, a number that may be too small for it says so on its own line, with how much was not:
`vulns 72 distinct: critical 4, …; not checked for 53 of 535 components`. See [incomplete results](#incomplete-results).

A file or a component can have a name with a line break or a control character in it. On the terminal and in the log of a CI job
such a character is written as its number (`\u000a`), so that a name cannot add a line of its own there. JSON and CSV files have
the name as it is.

## Files

### `binwitness.json`

Everything: components with evidence, locations, file hashes, published-artifact comparison, other coordinates
of the same file, licenses, vulnerabilities with the [reachability](reachability.md) of each affected
component, upgrade advice; first-party and unidentified files; warnings; data sources with fetch times. `identity` is a random value
that tells one scan from the next into the same directory, and `script_files` has the SHA-256 of the scripts that components were
recognised in.

`applications` lists what was delivered itself, where its own coordinates are [no component](candidates.md#the-application-itself---product):
`purl`, `name`, `version`, `locations`, and in `why_no_component` either `first-party` (you named it) or `name-not-public` (no public
list has the package, and it has no finding).

Where a scan says something in a sentence, such as a warning or a reason, a field beside it has what the sentence is made of:
`warnings_coded` beside `warnings`, `reason_coded` beside `reason`, `method_coded` beside the `method` of a piece of evidence, and
`not_checked_coded`, `targets_from_coded` and `text_coded` likewise. It is an object with a `code` and, in `values`, the names and
numbers in the sentence, which can be such objects themselves; or a list of them, in the order of the sentences or of their parts.
Where the parts are not put together as usual, by ", " between names and "; " between sentences, there is an object with the `parts`
and what is `between` them.
[The report in Chinese](#reporthtml) is made from these. The code says what a sentence means whatever its wording, which may change
in any version; a later version can have more codes. Results of versions before 1.20.0 have none.

### `sbom.cdx.json`

CycloneDX 1.5 SBOM with vulnerabilities, identity evidence, occurrences and the [dependency
graph](#dependency-graph).

A component found in several different files has one entry per file, each with its hashes. If it is merged into other jars as
well, it has one more for that, without hashes (`#merged` at the end of its `bom-ref`). First-party and unidentified jars are
`file` components with their hashes.

Recognized SPDX expressions go in `expression`. Other declarations retain their text in `license.name`.
Licenses identified by name use `license.id` when available. `metadata.component` describes what was scanned.

A vulnerability's reachability is a `binwitness:reachability` property, not a VEX `analysis`: "no path found"
is not "not affected".

What the scan did not check is a `binwitness:incomplete` property of `metadata`, one for each entry of the summary's
`INCOMPLETE`, `NOT COVERED`, `MISSING` and `NO VERSION` lines, one for the jars that could not be identified, one for the
[packed scripts](scanning.md#vendored-javascript-files) whose contents are not known, one for the
[source code that came without what is built from it](scanning.md#source-code-without-what-is-built-from-it) in each language and one for `--no-vulns`. A complete scan has none.

### `sbom.spdx.json`

SPDX 2.3 SBOM with the same packages: one per input, per file, and per component that is merged into other jars, each with its
purl and declared license, and a file with its checksums.

`CONTAINS` follows where each was found (a jar in a war, a library shaded into the jar it is in), `DEPENDS_ON`
the dependency graph. Vulnerabilities are `SECURITY` references to OSV on the packages they affect.

Declarations keep explicit GPL, LGPL and AGPL `-only` and `-or-later` identifiers and recognized `WITH`
exceptions. Unrecognized declarations use a `LicenseRef-` that carries the original text.

What the scan did not check is in the document's `comment`, which then starts with `Not complete:`. The comment of a
package whose vulnerabilities were not looked up says so, and why.

### `components.csv` and `vulnerabilities.csv`

The components and the vulnerabilities in spreadsheet form, UTF-8 with a byte order mark so that Excel reads
non-ASCII paths correctly.

The last five columns of `components.csv` are the upgrade advice, the release family, [what brings a
package in](#what-brings-a-package-in), `vulnerabilities as a product` and `why no license`; for a family member the advice is
the family's, with its own in parentheses. `vulnerabilities as a product` is filled in only for the application that was
delivered, when its [vulnerabilities as a product](candidates.md#the-application-itself---product) were not checked. An
application that is no component gets a row of its own for that, with the ecosystem `APPLICATION`. `why no license` is filled in
where the license is unknown: `not looked up` (the lookup failed or was turned off), `looked up, none found` (neither the registry nor the
file states one), `not asked: …` ([the name or the version is on no public list](network.md#maven-names-that-are-not-known-to-be-public)), or
`not known` for a result of a version before 1.18.0, which did not keep these apart. `license.looked_up` and `license.not_asked` in
`binwitness.json` tell the same.

The records of a [product that you named](candidates.md#the-application-itself---product) are rows of `vulnerabilities.csv` too,
with `product named by the user` in `affects`.

Among the last columns of `vulnerabilities.csv` are the reachability of each affected component, in one line,
whether the finding affects development dependencies alone, and `accepted`: what a [gate](gate.md#accepted-risks) was told of an
accepted risk, empty without `--accepted`.

Where the vulnerabilities of a component were not looked up, a count in `components.csv` is blank instead of 0. When
the scan did not check everything, the last row of `vulnerabilities.csv` has the id `INCOMPLETE` and names in `summary`
what was not checked, [by what that means](#four-kinds-of-what-is-not-known), so that a table without findings is not taken for a clean one.

A cell that a spreadsheet would run as a formula (a file named `=cmd…jar`) is written with a leading
apostrophe.

### `upgrades.csv`

What to change, in the order to take it, with the target version, what that clears and what remains, and why. [Upgrade
advice](upgrades.md#in-order-upgradescsv) explains the columns. The same rules hold for it: UTF-8 with a byte order mark, no
formulas, and an `INCOMPLETE` row when something was not checked.

### `candidates.csv`

The [NVD candidates](candidates.md), one row per record and component. When candidates were not looked for, a
single row says why.

### `project-files.json`

Written for a scanned directory: digests by which binwitness knows the project's files again when a [review cites
them](mcp.md#files-that-are-as-they-were-scanned). Keep it beside `binwitness.json`; without it such evidence is
marked `unconfirmed`. It holds no name and no path in plain text, but [names can be
guessed](limitations.md#evidence-from-project-files-vouches-for-those-files-alone) from it, so treat it like the
result.

### `requests.jsonl`

What the scan asked of services on the network, one request to a line, and what for. [What a scan has
sent](network.md#what-a-scan-has-sent-requestsjsonl) explains the fields.

### `gate.json`

Written only with `--fail-on` or `--fail-on-kev`: the exit status, and [what it rests on](gate.md#gatejson).

### `report.html`

A scan does not write it: `binwitness report out` makes it from the `binwitness.json` in `out`, without asking any service, and
`-o DIR` writes it elsewhere. It is one file with nothing outside it, in black and white, to be read in a browser, printed or
handed on. The first lines have the numbers and the dates of the vulnerability data, from that of the oldest source to that of the
newest; for a service that is asked, the day of the oldest answer counts. The order after that is that of what a reader has
to do:

1. What is not known, [by what that means](#four-kinds-of-what-is-not-known): lookups that failed or were turned off, what
   became of the application itself (whether its own product was looked up, with `--product`), scripts that could not be looked
   up, files without a known name or version, projects whose dependencies are not in the result, and the scan's warnings.
2. What to change: the steps of `upgrades.csv`, in its order, with what each clears, what remains and why, [why a lower version that
   an advisory names as fixed is not the target](upgrades.md#why-the-target-is-not-a-lower-version) (`Not lower`), and what else could be done. A step
   that only the target of another one calls for is indented below that one. Components for which
   no upgrade could be verified follow, and the risks that were accepted. A vulnerability that is in several components is
   cleared in several steps, so the numbers of the steps can add up to more than there are.
3. The vulnerabilities, each with the components it is in, where they are, how each is known, the version that has the fix and what
   the search for a path found. Records that may concern a component, and that nobody has confirmed, are in a table of their own:
   the 20 most severe, with the number of the rest, which `candidates.csv` has. A second table names the
   [advisories that nothing places](candidates.md#advisories-that-nothing-places) on a module of the delivery. Neither counts as
   vulnerabilities.
4. All components with licenses, the data sources with their dates, the options, and what the scan asked of services.

Long lists of files and names stop after 20, the places of one component after 3, with the number of the rest and the field of
`binwitness.json` that has them all.
Vulnerabilities, steps and components are never cut.

A `gate.json` in the directory is taken up if it is about this very scan: the exit status, and beside each vulnerability who
accepted it, until when and why. Of an assistant's [reviews](mcp.md#reviews) it gives the number and the file they are in, not what
they conclude.

File names, package names and the text of advisories are shown as text whatever is in them. Characters that cannot be seen, or that
turn the order of others around, are written as their code, like `\u202e`. The page has no script, and its own policy keeps a browser from loading or
running anything.

It is in English, or in Chinese with `--language zh-CN`; the language of the system is not looked at. Both have the same numbers,
names and links in the same places. In Chinese as well, names, versions, identifiers, options and what an advisory says stay as they
are. What the scan has only in English is marked as such: the text of an error with 「原始诊断」, and a sentence of an earlier version
that has no code with 「扫描记录原文」. No other command and no other file has a second language, so a result need not be scanned again
for a report in the other one.

The wording and the layout may change in any version. For a program there is `binwitness.json`.

### `reviews.json` and `reviews.csv`

A scan does not write these. An assistant's [reviews](mcp.md#reviews) are kept in `reviews.json` beside
`binwitness.json`, and `binwitness reviews out -o DIR` makes a table of them. A later scan into the same directory leaves them
there; the table then says of each whether [what it cites is still the same](mcp.md#after-a-later-scan).

## Incomplete results

### Four kinds of what is not known

The last row of the tables, the log of a gate, `gaps` in `gate.json` and the first section of `report.html` sort what a result
does not tell by what follows from it, in the same words:

| Said as | What it is | A gate |
|---|---|---|
| `INCOMPLETE, and a gate exits with 4 instead of 0` | a lookup of a component's name or of its vulnerabilities was due and came to nothing, a file could not be read, or a name was not sent: there may be vulnerabilities that the result does not have | status 4 if nothing counts |
| `INCOMPLETE, with no effect on a gate` | the same of something else: licenses, upgrade targets, dependencies, the comparison with the published artifact | no effect; for the KEV catalog, status 4 with `--fail-on-kev` |
| `NOT KNOWN` | it was looked at and could not be told: jars that no source identifies, scripts that no published package has, packed scripts, Python packages without metadata, the libraries of source code that came without its build, names without a version, what a jar depends on | no effect |
| `OUT OF SCOPE` | binwitness does not look at it, or was told not to: projects that were not built or are of an ecosystem it does not read, packages that a project asks for and the delivery does not have or that come from outside the registry, what was taken for your own, [Maven names that are on no public list](network.md#maven-names-that-are-not-known-to-be-public), and what `--no-vulns` or `--no-upgrades` turned off, and the packages of the operating system in a container image | no effect |

A line names one or a few of each and the field of `binwitness.json` that lists them. The number of one kind cannot be added to that of
another, as one file can be in both.

`OUT OF SCOPE` does not say that there is nothing to look for. The packages that a project asks for and the delivery does not have are
installed with it, and their vulnerabilities are not in the result; the lines on them say so.

The log of a gate does not name the gaps that cannot hide a component from it: licenses, upgrade targets, what a jar depends on,
the comparison with the published artifact, and the KEV catalog without `--fail-on-kev`. `gaps` in `gate.json` has these as well.

### What the lines say

When a lookup fails (a service is down, or `--offline` finds nothing cached), a file cannot be read, or a package is not looked
up because [its name may not be public](network.md#packages-from-a-registry-of-your-own), the summary has an `INCOMPLETE` line saying what was not checked, `summary.incomplete` in `binwitness.json` counts it, and each
component whose vulnerabilities were not looked up has `vulnerabilities_checked: false`. No vulnerabilities there means
"not checked", not "none". The SBOMs and the tables say so as well, each in the way described above.

Where a [local dataset](datasets.md) that is not installed would have answered an offline scan, or looked up a name that is not sent, the
line after it has the command: `binwitness db sync osv-pypi installs data that this scan did not have`. The log of a gate and
`report.html` have it as well, and `summary.datasets_to_install` lists the datasets.

A `not asked` line counts the [Maven names and versions that were not sent](network.md#maven-names-that-are-not-known-to-be-public) because
no public list has them. The scan counts as complete all the same, and the exit status stays as it is. Their components have
`vulnerabilities_checked: false` too, with the reason in `vulnerabilities_not_asked`. `names_not_asked` lists them, and
`summary.names_not_asked` has the numbers and the date of the list (`public_as_of`).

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
project itself uses. Neither the version that is asked for nor its vulnerabilities are in the result. `missing_dependencies` has them by file, each with the range that is asked for.

A `NO VERSION` line counts what is known by name only and was therefore not looked up: requirements without an exact
version, unless the package is in the result from the same project or one above it; scripts of a package whose version
could not be told; packages that come from a repository or an archive instead of the registry. It does not change the
exit status, nor do `NOT COVERED` and `MISSING`.

A `NOT KNOWN` line counts the [packed scripts](scanning.md#vendored-javascript-files) whose contents nothing in the
delivery tells. Another names what [source code without a build file or what is built from
it](scanning.md#source-code-without-what-is-built-from-it) imports, which `source_only` lists. Neither changes the exit status. Jars that could not be identified are on the summary's `jars` line, and the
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

Each jar's dependencies are those its own POM declares (`META-INF/maven/.../pom.xml`), with those that its parent POMs add. A
jar that carries none, such as a Gradle build, takes those of the POM published with it, if the file is the published one. A
dependency is linked to a jar delivered with the one that declares it: in the same innermost archive (a war, a
distribution zip), the same container image or the same scanned directory, or carried inside it (a Spring Boot
jar's `BOOT-INF/lib`).

It is matched by groupId and artifactId; versions are not compared, since the version delivered is the one the
build chose. Test dependencies are left out; provided and optional ones count when the delivery carries them
anyway.

A library merged into a jar has the dependencies that its own `pom.xml` in that jar declares. They are looked for among the
libraries merged into the same jar first, and only when they are not there in the jars delivered beside it. The jar's own
`pom.xml` is told from those of the libraries by the coordinate it states. A `pom.xml` that states another coordinate than the
library's is not used.

A published POM can have been rewritten when the libraries were merged, without the dependencies that are inside now. So when
the dependencies of such a jar could only be read from there and none of them is delivered, they are given as not known.

Parent POMs are read as published. For a jar that is the published file, they are those that its `pom.xml` names. The
`pom.xml` of any other jar, and of a merged library, may have been changed, and its parent may be one of your own. So the
published POM of the same coordinate is asked for instead, and what it and its parents declare is added. Of the profiles in a
POM, those count that are for all Java versions from one on (`[9,)`), and if there are none, those that are active by default.
Parents are not asked for when the jar is one of your own (`--first-party-group`) or the scan has no coordinate for it. Maven Central
is asked only for POMs whose name and version [are known to be public](network.md#maven-names-that-are-not-known-to-be-public). The
`--maven-repo` repositories are asked for the others as well.

Four things are not seen: dependencies whose artifactId is a property that no POM defines, those of a profile that depends on
a property, a file or an operating system, those of a merged library that came without its `pom.xml`, as many Gradle builds
do, and what a parent POM adds that is not published.

In `binwitness.json`, `depends_on` on each component and first-party or unidentified jar lists what it depends
on, by purl (`file:<sha1>` for a jar without one). `[]` means none of its dependencies is delivered, `null`
that they are not known. A component that is there more than once has what all its copies depend on. `merged_copies` on a
component lists the jars it is merged into (`jar`, their SHA-1), each with what its `pom.xml` in there declares
(`dependencies`, absent when it has none there).

`dependencies` on a file or a merged copy has the names declared (`declared`), the POM they are from (`source`), the published
POMs that were read in addition (`also_from`), and `parent_not_read` when one of the parents could not be read: there may be
more dependencies then.

`summary.dependencies` counts where they were read from, and in `parents_not_read` the files whose parents could not all be
read; `merged_libraries` in it does so for the libraries merged into jars.
The SBOMs carry the same graph: `dependencies` in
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
