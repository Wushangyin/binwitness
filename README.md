# binwitness

**English** · [简体中文](https://github.com/Wushangyin/binwitness/blob/main/README.zh-CN.md)

Software composition analysis for **what was actually delivered**: jars, wars, `docker save` images, zip
bundles, front-end builds and Python environments, nested to any depth. Every component in the result carries
the evidence it was identified by, so each line of a report can be defended. For each vulnerable component it
names the nearest published release outside the package's advisories.

```
$ binwitness scan release.zip -o out
components   34  (maven 34; exact 5, declared 29)
jars         5 distinct: third-party 5
vulns        133 distinct: critical 12, high 73, medium 46, low 2, known exploited 2
  critical CVE-2021-44228       org.apache.logging.log4j:log4j-core 2.14.1, upgrade to 2.25.4 KEV
  critical CVE-2015-7501        commons-collections:commons-collections 3.2.1, upgrade to 3.2.2
  critical CVE-2019-16942       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  ...
upgrades     upgrade on the same line 22; 2 advisories name a fixed version that is not published
candidates   2 NVD records not attributed to a package in the local OSV data, not counted above
licenses     permissive 34
```

This is shortened; the [full
summary](https://github.com/Wushangyin/binwitness/blob/main/docs/output.md#the-terminal-summary) is in the
docs. The zip holds five jars from Maven Central, and the scan finds 34 components in them: netty-all bundles
27 modules, and ognl and javassist are shaded into mybatis. No advisory filed against `netty-all` itself
affects this version, while its modules carry 71. For jackson-databind it proposes 2.18.11, not the 2.9.10.1
that fixes the first of its findings, since dozens of later advisories cover 2.9.10.1 too. (Counts are from
October 2026 data.)

## Why another SCA tool

Trivy, Syft/Grype and OSV-Scanner identify jars and report vulnerabilities well. binwitness is built for the
reviewer who receives a delivery from someone else and has to sign off on the result.

- A component is named on evidence only: its content matches a published artifact, or it declares its own
  coordinates. A library merged into a jar or a bundle that still says its version in its own code is named too, marked as
  the weaker evidence it is. File names are never turned into coordinates, and what stays unidentified is listed with
  the reason.
- Fat-jar builds re-zip their dependencies, so file hashes stop matching. binwitness compares such a jar with
  its release entry by entry and tells a repackaged jar from one whose classes were changed.
- An upgrade target is a version that was really published, checked against every advisory of the package. The
  "fixed in" of an advisory is only the first fix of one flaw.
- Another scanner's report can be checked finding by finding, with each disagreement classified.
- What was not checked never looks clean. Failed lookups mark the result `INCOMPLETE`, CVEs that no advisory
  attributes to a package are listed apart as candidates, and every data source is given with its date.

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

binwitness uses only the Python standard library (3.10+). The optional MCP server needs the MCP SDK.

## Scanning

```
binwitness scan INPUT... -o OUTDIR [options]
```

| In the delivery | What is read |
|---|---|
| Java | jars at any depth (fat jars, wars, ears, plugins) and the libraries shaded into them |
| JavaScript | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `node_modules`, packages as npm packs them (`.tgz`), and copied `.js` files that match an npm release |
| Python | `requirements*.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml`, installed packages, wheels and source packages |
| Container images | `docker save` tarballs and OCI image layouts, looking only at files that exist in the final image |
| Archives | zip, tar, rar and 7z |

A source repository is scanned after its build: the versions are in the jars and lock files, not in a `pom.xml` or
`package.json`. A back end that was not built and a front end without a lock file are named on the summary's
`NOT COVERED` line, and so are the dependency files of what is out of scope: Go, .NET and others. OS packages and
native libraries are out of scope too.

The options used most:

| Option | Purpose |
|---|---|
| `--first-party-group com.acme` | your own code, by Maven groupId: never looked up, listed apart. `--first-party-npm @acme/` and `--first-party-pypi acme-` do the same for packages |
| `--fail-on high` | exit with status 3 on findings of this severity or above, and with 4 when there are none but the scan was incomplete or found nothing at all (for CI); [what 0 means](https://github.com/Wushangyin/binwitness/blob/main/docs/scanning.md#the-exit-status-of---fail-on) |
| `--fail-on-kev` | the same for findings that are known to be exploited, whatever their severity |
| `--fail-on-ignore-dev` | with either: do not count findings that affect development dependencies alone, malicious packages excepted |
| `--accepted FILE` | with either: do not count the [risks that were accepted](https://github.com/Wushangyin/binwitness/blob/main/docs/gate.md#accepted-risks) in that file |
| `--lookup auto\|local\|online` | whether [local datasets](#local-datasets) or online services answer lookups |
| `--offline` | no network: local datasets and the response cache only |
| `--class-search` | try to identify rebuilt jars that carry no coordinates; sends one class name per such jar to Maven Central |
| `--maven-repo URL` | another Maven repository, for versions Maven Central does not have |

[Scanning](https://github.com/Wushangyin/binwitness/blob/main/docs/scanning.md) has all options and says how
each kind of file is identified.

### Output

| File | Content |
|---|---|
| `binwitness.json` | everything: components with their evidence and locations, findings, upgrade advice, unidentified files, warnings, data sources and their dates |
| `sbom.cdx.json`, `sbom.spdx.json` | CycloneDX 1.5 and SPDX 2.3 SBOMs |
| `components.csv`, `vulnerabilities.csv` | the components and the vulnerabilities, for spreadsheets |
| `upgrades.csv` | [what to upgrade](#upgrade-advice), in order, with what each step clears and what remains |
| `candidates.csv` | [NVD candidates](#nvd-candidates) |
| `project-files.json` | for a scanned directory: salted digests of its files, by which a [review's evidence](https://github.com/Wushangyin/binwitness/blob/main/docs/mcp.md#files-that-are-as-they-were-scanned) is checked |

When a lookup fails, the summary has an `INCOMPLETE` line, and a component whose vulnerabilities could not be
looked up says so: its zero means "not checked", not "none".
[Output](https://github.com/Wushangyin/binwitness/blob/main/docs/output.md) describes each file, and how
severities, duplicate advisories and licenses are handled.

### Dependency graph

Jars are linked by the dependencies their POMs declare, and both SBOMs carry the graph. For an npm or
Python package with findings, the result says [what brings it
in](https://github.com/Wushangyin/binwitness/blob/main/docs/output.md#what-brings-a-package-in): which
packages require it, by which range, and whether the proposed version fits. See [Dependency
graph](https://github.com/Wushangyin/binwitness/blob/main/docs/output.md#dependency-graph).

### NVD candidates

Some CVEs never get an advisory that names a package; NVD describes them only by product (a CPE). binwitness
learns which CPE stands for a package from the CVEs OSV does attribute to it, never by comparing names, and
lists the CPE's other records that cover the version in use. With the `cvelist` dataset it also reads records
NVD has not given a CPE yet, as their CNA published them. An advisory on another module of a delivered
library's project gives a candidate where something shows that the library has the flaw, and is listed apart
where nothing tells.

Candidates are leads for manual review. They are kept out of the findings, the counts and `--fail-on`. They
need local copies of the data (`binwitness db sync nvd vulns`); without them the summary says candidates were
not checked. See [NVD candidates](https://github.com/Wushangyin/binwitness/blob/main/docs/candidates.md).

The application you scan may be a product with CVEs of its own. The summary says when it was not looked up as one;
`--product vendor:product:version` lists what NVD has of it, apart from the findings, and `binwitness products TEXT` finds
the name.

### Upgrade advice

For every vulnerable component binwitness reads all advisories of its package and the list of versions
actually published, and names the nearest later version outside them, on the same major line where there is
one. It says so when only another major line helps, when no published version does, or when the artifact moved
to new coordinates. Artifacts released together, such as the Spring modules, get one common target.
`upgrades.csv` lists the steps in the order to take them; the summary shows the first 20.
Compatibility with the application is not assessed. See [Upgrade
advice](https://github.com/Wushangyin/binwitness/blob/main/docs/upgrades.md).

### Reachability

For Java, each finding says whether the application's own classes can reach the classes the fix changed or the
advisory names. The answer is `potential_path`, with the chain and the evidence of each step; `no_path_found`;
or `not_analysed`, with the reason. The search follows classes, not methods.

It is evidence for the reviewer, not a filter: no finding is removed or downgraded for it. A path does not
prove that a flaw can be exploited, and "no path found" does not prove that it cannot. See
[Reachability](https://github.com/Wushangyin/binwitness/blob/main/docs/reachability.md) for how the search
works and what it does not follow.

## Local datasets

By default binwitness asks online services and caches every answer. Whole datasets can be kept on disk instead
and updated incrementally:

```
binwitness db sync java               # OSV advisories for Maven, KEV, Maven Central's hash index
binwitness db sync all                # everything, candidates included
binwitness db sync                    # update what is installed
binwitness db status
```

With them installed, `--lookup local` identifies jars and matches advisories without sending anything. The
hash index is a download of 1 GB, the others are smaller. [Local
datasets](https://github.com/Wushangyin/binwitness/blob/main/docs/datasets.md) lists them with their sizes and
sources, and says what still needs the network. On a machine without internet access, `binwitness cache` lists the
licenses and dependencies that a scan lacked, for [another machine to look
up](https://github.com/Wushangyin/binwitness/blob/main/docs/network.md#machines-without-internet-access).

## Comparing two scans

```
binwitness compare first/ second/ -o comparison
```

For a retest: each finding is `fixed`, `remaining`, `new`, `unconfirmed` (it is gone, but the new scan cannot
tell why) or `no-longer-reported` (the advisory changed, not the delivery), with the reason. No service is
asked. See [Comparing two
scans](https://github.com/Wushangyin/binwitness/blob/main/docs/comparing.md#comparing-two-scans).

`compare` takes the `--fail-on` options as well, and then counts only what is new or has become worse. [A gate for
CI](https://github.com/Wushangyin/binwitness/blob/main/docs/gate.md) says what counts, how a risk is accepted until a day, and has an example for GitHub Actions.

## A report to hand on

```
binwitness report out
binwitness report out --language zh-CN      # in Chinese
```

This makes `out/report.html` from a scan's result: one page for the browser or the printer, without scripts or anything to load. What
was not looked up comes first, then what to change, then each vulnerability with what it rests on. See
[`report.html`](https://github.com/Wushangyin/binwitness/blob/main/docs/output.md#reporthtml).

## Cross-checking another scanner

```
binwitness crosscheck out/binwitness.json other-tool.csv -o crosscheck.json
```

This takes another tool's CycloneDX or CSV export. Every finding that binwitness did not reproduce is looked
up in GitHub's reviewed advisories and classified: a real miss, another module of the same project, another
package, a version outside the range, or an advisory without any package. See [Cross-checking another
scanner](https://github.com/Wushangyin/binwitness/blob/main/docs/comparing.md#cross-checking-another-scanner).

## MCP server

`binwitness mcp` lets an AI assistant run scans and read their results over the [Model Context
Protocol](https://modelcontextprotocol.io) (stdio):

```
claude mcp add binwitness -- binwitness mcp --root /home/me/deliveries --lookup local
```

The assistant can only scan files under `--root`. By default it gets no code: `--code-access` decides whether
it may read disassembled classes and configuration files, and at the `masked` level names and strings of the
application are replaced by tokens. What the rules cannot settle, such as whether an npm or Python project uses
the flawed part of a package, it can judge and record with evidence that binwitness checks; the findings and
their counts stay as they are. See [MCP
server](https://github.com/Wushangyin/binwitness/blob/main/docs/mcp.md) for other clients, the tools and the
access levels.

## What leaves your machine

No file content is uploaded. An online scan sends SHA-1 hashes of jars, SHA-256 hashes of JavaScript files
that may be copied libraries, the names of published packages that those files are of or say they are, component
coordinates and versions, and CVE ids; for reachability it fetches the fix commits that advisories cite. First-party jars are not looked up. Packages from a
registry of your own and Maven coordinates are sent only if their names are known to be public. A class name is sent only with
`--class-search`. With `--lookup local` nothing is sent. Every scan writes what it sent, and what for, into `requests.jsonl`.

What the MCP server returns goes to the client connected to it, and from there possibly to a model provider.
[What leaves your machine](https://github.com/Wushangyin/binwitness/blob/main/docs/network.md) has the full
list, with every service contacted.

## Limitations

- Vulnerability coverage is that of OSV. Vendor and national databases are not queried, so treat the count as
  a lower bound.
- A private build, a fork or a relocated copy without `pom.properties` stays unidentified unless the delivery
  also holds an identified copy or `--class-search` finds it.
- Of the code that webpack or rollup merged into bundles, only the libraries that say their version in it are named.
  Deliver the lockfile along with it.
- For Python, packages are taken from lock files, requirements and installed metadata. Installed files are not
  compared with their release, and there are no candidates and no reachability.
- A cold-cache scan mostly waits for lookups: about three minutes for a war with 190 jars, about a quarter of
  an hour for a delivery with over a thousand.

[Limitations](https://github.com/Wushangyin/binwitness/blob/main/docs/limitations.md) has the rest. Read it
before relying on a result.

## Documentation

| Page | Content |
|---|---|
| [Scanning](https://github.com/Wushangyin/binwitness/blob/main/docs/scanning.md) | options, how each kind of file is identified, which coordinates name a file |
| [Output](https://github.com/Wushangyin/binwitness/blob/main/docs/output.md) | the summary, the files, severities, licenses, the dependency graph |
| [NVD candidates](https://github.com/Wushangyin/binwitness/blob/main/docs/candidates.md) | how a CPE is linked with a package, what is left out or flagged, CNA records |
| [Upgrade advice](https://github.com/Wushangyin/binwitness/blob/main/docs/upgrades.md) | the verdicts, how a target is chosen, caveats |
| [Reachability](https://github.com/Wushangyin/binwitness/blob/main/docs/reachability.md) | the three answers, how the search works, what it does not follow |
| [Local datasets](https://github.com/Wushangyin/binwitness/blob/main/docs/datasets.md) | contents and sizes, lookup modes, updates, sources and terms |
| [Comparing results](https://github.com/Wushangyin/binwitness/blob/main/docs/comparing.md) | two scans of a delivery, a retest step by step, another scanner's report |
| [A gate for CI](https://github.com/Wushangyin/binwitness/blob/main/docs/gate.md) | exit statuses, what counts, accepted risks, an example |
| [MCP server](https://github.com/Wushangyin/binwitness/blob/main/docs/mcp.md) | client setup, tools, code access, reviews, disclosure log |
| [What leaves your machine](https://github.com/Wushangyin/binwitness/blob/main/docs/network.md) | what is sent, to which service |
| [Limitations](https://github.com/Wushangyin/binwitness/blob/main/docs/limitations.md) | what the results cannot tell |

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
