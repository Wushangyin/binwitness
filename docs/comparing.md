# Comparing results

[README](../README.md) · **English** · [简体中文](zh-CN/comparing.md)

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
| `unconfirmed` | not found, but the new scan does not show why: its lookup failed, or the component is gone while its file (or the jar that held it) is there unidentified, a requirement or script names it without a version, a package of its name now comes from a repository or a Linux distribution instead of the registry, its lock file gave way to packed scripts, some files were not read or not looked up, its project came without its build or lock file, or the new scan was told to leave out more |
| `no-longer-reported` | the same version is still delivered: the advisories changed, not the delivery. Or the very file is, and the new scan identifies it as another component (`identified-differently`) |

Options of the two scans that decide what is found (`--exclude`, first-party prefixes, `--class-search` and so
on) are compared as well, and a difference is named, since it can make a finding come or go.

Projects that only one of the scans [could not cover](scanning.md#dependency-files-that-are-not-read) are named
too. A project is told by its folder below the input. A folder or archive that differs only in a version, a date
or a commit (`shop-1.0/web`, then `shop-1.1/web`) is the same one; one moved or renamed otherwise counts as
another project, which can leave a fixed finding `unconfirmed`.

A package can be at a newer version in one project while the project that had the affected version is one the new
scan could not cover. The newer version says nothing of that project, so the finding is `unconfirmed`. It is `fixed`
when the new scan still reads what had the affected version: the project's lock file or installed packages, or the
jar. These can leave it `unconfirmed` all the same:

- a project below the lock file that got its versions from there and is not covered any more, as the lock file has them no
  longer or at versions that the project does not accept. A result of a version before 1.8.0 does not tell which projects
  did, and any one below that is newly not covered counts;
- a package that is gone from a Python environment, when the project that the environment is of is not covered any more;
- when a jar is gone, any Java project without its build, as the jar could be its own.

A project that came without its own lock file or installed packages can count as covered all the same, because a lock file
or a Python environment above it happens to have all that it asks for (`taken_for_covered`). That one need not be the
project's, so what its own had is `unconfirmed`, unless something says that the one above is for it: a workspace, the
lock file itself, or the project being installed in the environment.

A project that neither scan could cover may still have had a part of its versions stated, by a few jars beside its
`pom.xml`, say. When that part is gone and nothing else is read in its place, what was in it is `unconfirmed` as well. For
Python this holds even when the requirements or lock file that named a package is still read, but no longer names it.

Packed front-end code (`bundled_scripts`) does not tell what is in it. When the lock file or `node_modules` that had an npm
package is gone, and the new delivery has such code with no lock file or `node_modules` to go by, the finding is
`unconfirmed` (`only-in-packed-scripts`). One in a folder above counts only if the code is not in the folder that lost its
own, or in a new one, or if something says that it is for the project there.

The same caution holds within one project. When a package that was in several places is still found in one of them, at a
version that is not affected, the finding is `unconfirmed` as long as one of the other places may still hold the old
one: a jar or script of its name is there that could not be identified, a requirement names it without a version, or the
new scan left out or could not read files where the package was. A newer version beside a file that the new scan was
told to `--exclude`, or could not read, does not make up for it either. This is told folder by folder: that another project
states a version now, or no longer has such a jar, does not make up for it. What could not be read counts only against
the packages that it can hold, so that a jar that was not looked up leaves no npm package open.

When a component went but its vulnerability is still there in another package (new coordinates, for one), the
row of the old package lists it in `same_vulnerability_in`, and the summary counts such rows. [NVD
candidates](candidates.md) are not compared.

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
it `same-project-other-module`.

When the scan has [candidates](candidates.md), a finding of the other tool that is also a candidate of this
scan for the same component carries the CPE in `candidate_cpe`, and the summary counts them per class. These
are typically the `unattributed` and `no-github-record` ones.

A GitHub token raises the API limit from 60 to 5,000 lookups per hour. binwitness reads it from
`GITHUB_TOKEN`, from `GH_TOKEN` or from `gh auth token`.
