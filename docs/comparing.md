# Comparing results

[README](../README.md) · **English** · [简体中文](zh-CN/comparing.md)

## Comparing two scans

```
binwitness compare first/ second/ -o comparison
```

For a retest: what a new delivery did about the findings of the one before. Both arguments are a
`binwitness.json` or the directory holding it, written by any 1.x release. An older one lacks a part of what `compare`
goes by; scan the old delivery again with the newer version where you still have it. The summary goes to the terminal,
and with `-o` everything goes to `comparison.json` and `comparison.csv`; for what remains or is new, the last column of the table says [what to do
about it](gate.md#what-to-do-about-a-finding). Nothing is looked up. A finding is
matched by its CVE and package, whatever the version, and each gets one status with its reason:

| Status | Meaning |
|---|---|
| `fixed` | the component is at another version that the finding does not affect, or is no longer delivered |
| `remaining` | still found, at the same version or at the new one |
| `new` | not in the old scan: a component or version that was not there, an advisory published since, or something the old scan had not checked |
| `unconfirmed` | not found, but the new scan does not show why: its lookup failed, or the component is gone while its file (or the jar that held it) is there, unidentified or taken for one of your own, a jar that is new could not be looked up, a requirement or script names it without a version, a package of its name now comes from a repository, a folder or a Linux distribution instead of the registry, its lock file gave way to packed scripts, some files were not read, or scripts not looked up, its project came without its build or lock file, or the new scan was told to leave out more |
| `no-longer-reported` | the same version is still delivered: the advisories changed, not the delivery. Or the very file is, and the new scan identifies it as another component (`identified-differently`) |

The numbers of findings are of vulnerabilities in a package: one that is in two packages counts twice. If a scan did not look
everything up, each line that this may have made too small or too large says so, and for which of the two scans.

The summary names an `unconfirmed` or `no-longer-reported` finding with the version that had it in the old scan. Other versions of the package
in the new delivery stand behind it, as in `3.3.1 (delivered now: 3.6.0)`, which does not say that they have the finding.

A `not known` line has what neither a registry nor a file gives a name or contents to, by kind and with the number in the old scan
and in the new one: jars that could not be identified, packed scripts whose contents are not known, scripts that no published package
was found to have, scripts and requirements without a version, Python packages without metadata, source files that came without what is built from them. `not_recognised` in `comparison.json` has the same. More
of it than before is a reason to look: what was a component there may be one of these now.

Options of the two scans that decide what is found (`--exclude`, first-party prefixes, `--class-search` and so
on) are compared as well, and a difference is named, since it can make a finding come or go.

A [product named with `--product`](candidates.md#the-application-itself---product) in both scans is compared as well, apart
from the findings and not counted with them: a line in the summary, `products` in `comparison.json`, and rows with the ecosystem
`product named by the user` in `comparison.csv`. One that is named in one scan only is not compared, and that is said.

Projects that only one of the scans [could not cover](scanning.md#dependency-files-that-are-not-read) are named
too. A project is told by its folder below the input. A folder or archive that differs only in a version, a date
or a commit (`shop-1.0/web`, then `shop-1.1/web`) is the same one, and so is an image that has another tag, comes from
another registry or was saved in another form; one moved or renamed otherwise counts as another project, which can leave
a fixed finding `unconfirmed`.

A package can be at a newer version in one project while the project that had the affected version is one the new
scan could not cover. The newer version says nothing of that project, so the finding is `unconfirmed`. It is `fixed`
when the new scan still reads what had the affected version: the project's lock file or installed packages, or the
jar. These can leave it `unconfirmed` all the same:

- a project below the lock file that got its versions from there and is not covered any more, as the lock file has them no
  longer or at versions that the project does not accept. A result of a version before 1.8.0 does not tell which projects
  did, and any one below that is newly not covered counts;
- a package that is gone from a Python environment, when the project that the environment is of is not covered any more;
- when a jar is gone from a folder of jars, or with the application that it was in, any Java project without its build, as
  the jar could be its own;
- a project at a new place that is not covered, or whose lock file could not be read, and that asks for the package, or
  for one that brought it in the old scan, in a range that takes the affected version, as it may have been split off
  from the other. For Java it is any project that only the new scan did not cover, and the version it asks for is not
  looked at, as well as one that it takes for covered though the package is not among the jars, or not in the version
  that the project states. What such projects ask for is in
  [`not_covered_asks`](scanning.md#dependency-files-that-are-not-read). Where the old scan does not know what requires
  what (`requirements_unknown`, or a `node_modules` without a lock file), any package of the same file, environment or
  `node_modules` may have brought it. What a package brings that the old scan does not have is not known, so that a
  project that asks only for such ones leaves nothing open; the comparison names it all the same;
- an archive (a jar, war, zip or tar), an installer, an image or a folder that the new scan could not read, or not in
  full (`not_read`). Anything can have been put into it, so nothing is `fixed` until it can be read, but for a package that
  was read in it at another version. One that the old scan could not read either is left aside;
- a lock file or requirements file that only the new scan could not read, when the project does not say what it asks for: no
  package of its ecosystem is `fixed` until it can be read;
- a jar of your own that has its libraries no longer in it, nor beside it, for what is gone with them;
- a project that asks for the package, or for one that brought it, while its lock file or `node_modules` does not have it
  ([`missing_dependencies`](scanning.md#dependency-files-that-are-not-read)), in a range that takes the affected version,
  when it did not lack it before;
- a requirements file that no longer names the package and has another one from a folder, a repository or an archive that it
  did not have before: what that is called and what it brings is told only where pip builds it (`not-from-the-registry`). One
  that is for development only leaves nothing open that was delivered;
- a requirements file that names, without its version, the package or one that brought it, in a range that takes the affected
  version, when the project did not ask for it in such a range before;
- a requirements file that still has what brought the package, in the same version, and no longer states the package itself;
- a requirements file that no longer states the package, or that is what is left of a project whose lock file or environment
  is gone, when the new scan could not ask PyPI what the packages of such files bring in (`requirements_not_looked_up`);
- a project that neither scan could cover, when it asks for the package, or for one that brought it, in a range that takes
  the affected version, and did not before.

A project that came without its own lock file, installed packages or build can count as covered all the same, because a
lock file, a `node_modules` or a Python environment above it, or for Java any place with jars, happens to have all that it asks for
(`taken_for_covered`). That one need not be the project's, so what its own had is `unconfirmed`, unless something says that
it is: a workspace, the lock file itself, the project being installed in the environment, or a jar or war of the project's
name. So is what was in the folders above and is gone with its file, and, if the project has another name or place now,
what is gone anywhere. For Java that holds for any jar, unless the project was taken for covered before as well. An npm or
Python project that was so before as well does not leave open what a lock file above it had, when that gave way to another
in the same folder, of another tool, say.

A package whose version only a Python environment told, and that the requirements of the same project name without one, is
`unconfirmed` when the environment did not come.

A project that neither scan could cover may still have had a part of its versions stated, by a few jars beside its
`pom.xml`, say. When that part is gone and nothing else is read in its place, what was in it is `unconfirmed` as well. For
Python this holds even when the requirements or lock file that named a package is still read, but no longer names it.

A `node_modules` counts for all that its project was delivered with. A package that is only for development, which the old
lock file listed, is gone (`component-removed`) when the new delivery has an install without such packages in its place.

A library known only by a [version number left behind](scanning.md#version-numbers-left-behind) is `unconfirmed`
(`no-longer-stated`) when the file that held it is still delivered and says no version any more: the number may have been taken
out, and the library not. Scans made before 1.10.0 did not look for such numbers, and those before 1.15.0 did not look up the
[scripts in published jars](scanning.md#vendored-javascript-files). What is found by these alone is `new` with the reason
`not-looked-for-before` when it is compared with an older scan, which does not mean that it was added since.

Packed front-end code (`packed_scripts`) does not tell all that is in it. When the lock file or `node_modules` that had an npm
package is gone, and the new delivery has such code that may be made of it, the finding is `unconfirmed`
(`only-in-packed-scripts`). That is code with no lock file or `node_modules` beside or above it, and code whose nearest one
is in a folder above the one that lost its own, or is new, unless something says that it is for the project there. Where the
lock file at the top of a project gave way to one in a part of it (`server/package-lock.json`), the code in that part counts
when it may be what another part, of which nothing tells now, was built into (a front end in the server's `public` folder). When
nothing tells any more what the project has, its folder being gone, for one, or only its sources left in it, it is the code of
any project that had none before. The same goes for a script that was there by itself: it can have been merged into packed code
that is new, though not into that of another project with a lock file of its own. Code that is the same, going by its SHA-256,
as what the project itself was built into before has the package wherever it is now. Code in a jar as Maven Central has it is that
library's; in the jar or war of an application it is not.

Where the lock file is still there and does not list the package any more, or at another version, that is what counts. When all
the packed code of such a project is the same as before, the comparison names it: either it is not made of those packages, or it was not
built again and the old versions are still in it.

A package in a `node_modules` of which only scripts are left, without its `package.json`, is `unconfirmed` too
(`file-unidentified`).

A library that is still delivered, but in a form that binwitness cannot tell ([limitations](limitations.md)), counts as
gone, and its findings as `fixed`: its classes in another jar without their `pom.properties`, a script inside a page, in an
`.mjs` or `.cjs` file or compressed by itself (`.js.gz`), or anything in a program of one file or in an installer that was
not taken for one.

The same caution holds within one project. When a package that was in several places is still found in one of them, at a
version that is not affected, the finding is `unconfirmed` as long as one of the other places may still hold the old
one: a jar or script of its name is there that could not be identified, a jar or script that had the package, in any
version, no longer tells what it has, a requirement names it without a version, or the new scan left out or could not read
files where the package was. A newer version beside a file that the new scan was
told to `--exclude`, or could not read, does not make up for it either. An old result of a version before 1.23.0 can have
[garbled names](limitations.md#file-names-in-a-zip-that-does-not-say-their-encoding): a file or folder is taken for the one that the new result
has by its right name if it can be but that one, and `fixed` is said only where the names as they are say so too. Where it may be one of several,
it cannot be told, and what was in it is `unconfirmed` (`file-unidentified`). So it is for a name that is not whole: it has marks in place of its
letters (`__.js`, `??.js`), or the byte of a backslash in a letter (as 表 in Japanese encodings), which was taken for the end of a folder's name.
Such a name is told from others only by what is before its first letter and behind its last, and by a length that is far from theirs. What a pattern
of `--exclude` may have left out by another name that it can have had is `unconfirmed` as well (`scanned-differently`). The same goes for two results
of which only one could read the names. Underscores in both are taken as they are, and
[some other names](limitations.md#file-names-in-a-zip-that-does-not-say-their-encoding) as well. All this is told folder by folder: that another project
states a version now, or no longer has such a jar, does not make up for it. What could not be read counts only against
the packages that it can hold, so that a jar that was not looked up leaves no npm package open. Nor does a jar that
could not be looked up count if the old delivery had it as well, the same byte for byte. Another build of it counts as a new
one, under the same name too, since what was merged into it is not known. Where the jars of your own are new in every
delivery, name them in both scans by how their file names begin (`--first-party-jar shop-`): they are not looked up then, so
that they do not count here. `--first-party-group com.acme` does the same for those that state their Maven coordinates.

When a component went but its vulnerability is still there in another package (new coordinates, for one), the
row of the old package lists it in `same_vulnerability_in`, and the summary counts such rows.

A row of a finding that remains also has the severity it had in the old scan (`old_severity`), and the summary says so where it changed.

[NVD candidates](candidates.md) are compared apart from the findings, when both scans looked for them. The summary has a line with
how many are new, remaining and gone, and names the worst of the new ones. `candidates` in `comparison.json` lists the new ones, and
`comparison.csv` has them as rows with the status `new NVD candidate`. One is new by its CVE and package, whatever the version; the
NVD data may have changed, or the rules by which candidates are found if the scans were made by two versions of binwitness.

To fail a build on what is new, see [A gate for CI](gate.md).

### A retest, step by step

1. Keep the result of the first delivery as it is: `cp -r out first`. A scan into the same directory replaces it.
2. Scan the new delivery into the same directory, with the same options: `binwitness scan second-delivery/ -o out`. Add
   `--keep-code` if the first scan had it. The [reviews](mcp.md#reviews) in `out/reviews.json` stay there.
3. Compare: `binwitness compare first out -o comparison`.
4. If there are reviews: `binwitness reviews out -o comparison --root second-delivery/` says of each whether what it cites is
   [still the same](mcp.md#after-a-later-scan). What has `changed` is to be reviewed again, and `review_queue` lists it first.
5. Go through `unconfirmed` by hand. It is neither fixed nor still there, but not known, and the reason says what to ask for: a build,
   a lock file, a file that can be read.

## Cross-checking another scanner

```
binwitness crosscheck out/binwitness.json other-tool.csv -o crosscheck.json
```

For every finding of another tool that binwitness did not reproduce, `crosscheck` looks up the advisory in
GitHub's reviewed database and classifies the disagreement. Tools that match by product name (CPE) attach an
advisory to every module of a product. This command shows how much of a report is noise of that kind.

The other tool's result can be CycloneDX JSON with a `vulnerabilities` section, or a CSV with the columns
`component,version,vulnerability`. In the CSV, `component` is `group:artifact`, `npm:name`, `pypi:name` or a
purl. A blank vulnerability means the tool identified the component and found nothing.

Only components that both tools identified at the same version are compared. Identification differences are
listed separately. CVE and GHSA identifiers and aliases are matched regardless of case and keep their original
spelling in the report. A CycloneDX component with a null `purl` is skipped with a warning.

A matching range under any coordinate of the same file confirms the finding. Each finding binwitness did not
reproduce receives one class:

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
lists it only as related (netty's for HTTP/2 Rapid Reset, CVE-2023-44487). For a Maven finding GitHub does not
attribute to the component, binwitness therefore also reads the OSV advisories of every module of its groupId:
one that affects this version and cites the CVE makes the finding `confirmed`, one for a sibling module makes
it `same-project-other-module`. A groupId that [is not known to be public](network.md#maven-names-that-are-not-known-to-be-public) is not sent; `groups_not_asked` in
the report lists these.

When the scan has [candidates](candidates.md), a finding of the other tool that is also a candidate of this
scan for the same component carries the CPE in `candidate_cpe`, and the summary counts them per class. These
are typically the `unattributed` and `no-github-record` ones.

A GitHub token raises the API limit from 60 to 5,000 lookups per hour. binwitness reads it from
`GITHUB_TOKEN`, from `GH_TOKEN` or from `gh auth token`.
