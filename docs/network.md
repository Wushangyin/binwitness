# What leaves your machine

[README](../README.md) · **English** · [简体中文](zh-CN/network.md)

binwitness sends the following to public services:

- SHA-1 hashes of jars, and SHA-256 hashes of JavaScript files that may be copied libraries (the project's own
  plain sources and build configuration are not looked up)
- for such a file, the name of the package that the hash index has it from, and that of the library that it is by its opening
  comment, its file name, its folder or the repository address in it, if binwitness's own list of published packages has that name
  (libraries on cdnjs and in WebJars, packages with an advisory, and the most requested ones on jsDelivr) or the index named it in
  the same scan. No other name is sent, so what your own scripts and folders are called stays here; nor is a version that npm does
  not have
- component coordinates and versions, those of the packages that lie in the delivery as archives (npm's `.tgz`, wheels and
  Python source packages) and those that a jar or war states itself included. Your own are left out with
  `--first-party-npm` and `--first-party-group`
- CVE identifiers
- for upgrade advice, the names of vulnerable packages: to OSV for all of their advisories, and to Maven
  Central, the `--maven-repo` repositories, the npm registry or PyPI for their published versions
- also for upgrade advice, when a Python package has findings: the names and versions of the other packages of the same
  lock file, list or environment, to PyPI, for what each requires, where the files do not say it
- the names and versions of the packages in [requirements files](scanning.md#requirements-files) that may not have everything, to
  PyPI, for what each requires. `--no-vulns` turns it off
- for [reachability](reachability.md), the GitHub commits and pull requests that the findings' advisories
  cite, to read which classes each fix changed, unless the local `fixes` dataset holds them as this version
  reads them. These are public URLs taken from the advisories; nothing of the delivery's code is sent.
  `--no-reachability` turns it off
- with `--class-search` only: one fully qualified class name for each jar that nothing else identified, and
  the coordinates its file name and manifest suggest. Classes under `--first-party-group` prefixes are never
  sent. An unidentified jar may be private code, so its class name can reveal a package name. Leave the option
  off when that matters.

It never uploads file contents. First-party jars are not looked up.

With `--maven-mirror`, requests for Maven Central files go to the mirror instead, so its operator sees which
coordinates you checked. The operators of `--maven-repo` repositories see the coordinates asked of them in the
same way.

With `--lookup local` nothing is sent at all. `binwitness db sync` only downloads public datasets and sends
nothing about your files.

## The MCP server

The MCP server sends only what the scans and tools it runs send to public services: the code, resource and fact
tools make no network requests and read only the local `<scan dir>/code/` store. A review is checked against
the scan and the project's files locally; only when its evidence quotes an advisory that the local datasets
lack is the advisory id sent to OSV, and never with `--lookup local`.

What the MCP server returns **to the connected MCP client** (and therefore to whatever model provider that
client calls) depends on `--code-access` (default `none`, which returns no bytecode or configuration); every
disclosure of code, resources or facts is logged locally in `<scan dir>/disclosures.jsonl`.

## Machines without internet access

To scan a machine with no internet access, copy the dataset directory and, optionally, the response cache
(`--cache-dir`, default `~/.cache/binwitness`) from a connected one, and scan with `--offline`. Without that option every lookup is
tried several times, which can take many minutes in all: the first connection that is not made is told at once on the error output,
with the host's name, and the scan goes on trying.

The datasets hold neither licenses nor published POMs. What an offline scan lacks of them can be looked up on another
machine and brought back:

```
binwitness cache wanted result -o wanted.txt                       # where the scan ran; result is its output directory
binwitness cache fetch wanted.txt -o answers                       # on a connected machine; needs no dataset
binwitness scan INPUT... -o result --offline --cache-dir answers   # where the scan ran, with the directory brought back
```

`wanted.txt` is a text file with one Maven artifact per line: `groupId:artifactId:version`, then what is missing. That is
`license`, or `pom` for the published POM, which tells the dependencies of a jar that carries no `pom.xml`. The list names
only artifacts that the `maven-hashes` dataset has, the local copy of Maven Central's public index; without the dataset
there is no list. The others are printed and left out: private ones, and a few public ones that the dataset lacks, for which
you can add a line. Your own components are not mentioned, and there are no file names, paths, hashes or findings in it. You
can delete lines before the list leaves the machine.

`cache fetch` asks deps.dev and Maven Central for these artifacts, and Maven Central for the parents that their POMs name.
An artifact that lacks only the POM is not sent to deps.dev. A list with anything else in it is refused, and nothing is sent
then. Each answer is read back from the directory. When a lookup failed, the command says so and exits with status 1; run
again, it asks for what is missing.

`--cache-dir` takes the place of the default cache in that scan. To use both, copy what is in the directory into the default
cache. With `--maven-mirror`, give the same URL to both commands and to the scan. npm and Python packages are not
covered, nor are repositories given with `--maven-repo`.

## Services contacted

| Service | Used for |
|---|---|
| [deps.dev](https://deps.dev) | jar hash to coordinates; licenses |
| [Maven Central](https://central.sonatype.com) | hash search fallback; published checksums; POM licenses and dependencies; `--class-search`; version lists for upgrade advice; the modules of a groupId for `crosscheck`; for candidates, POMs that tell a relocation or a packaging and the file listings of other modules' jars |
| repositories given with `--maven-repo` | checksums, jar directories, POM licenses and dependencies, and version lists of releases Central does not have |
| [OSV.dev](https://osv.dev) | vulnerabilities (GitHub Security Advisories and others); all advisories of a vulnerable package, for upgrade advice |
| [npm registry](https://www.npmjs.com) | published versions of vulnerable npm packages, for upgrade advice, and of packages that a JavaScript file matched or is a copy of by its comment, name or path |
| [PyPI](https://pypi.org) | published versions of vulnerable Python packages, for upgrade advice, and what the packages beside them, and those in requirements files, require |
| files.pythonhosted.org | PyPI's file host: the metadata of a wheel, when PyPI's own answer leaves out what the version requires |
| [jsDelivr](https://www.jsdelivr.com) | JavaScript file hashes; file lists of the releases next to a match, and of the release that it is by its comment, name or path |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | known exploited flag |
| [OSV data bucket](https://google.github.io/osv.dev/data/) | `db sync` of the OSV datasets |
| [ghcr.io](https://github.com/aquasecurity/trivy-java-db) | `db sync` of the Maven Central hash index |
| [Maven Central index](https://repo1.maven.org/maven2/.index/) | `db sync`: weekly additions to the hash index |
| [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds) | `db sync` of the `nvd` dataset |
| [Spring security advisories](https://spring.io/security) | `db sync` of the `spring` dataset |
| [cvelistV5](https://github.com/CVEProject/cvelistV5) | `db sync` of the `cvelist` dataset: snapshots and changes from github.com, single records from raw.githubusercontent.com |
| [GitHub commits](https://github.com) | `db sync` of the `fixes` dataset: the diff of each commit that a candidate's record, an OSV advisory or Tomcat's security pages cite; in a scan, for reachability, the diff of each commit or pull request a finding's advisories cite |
| [Apache Tomcat security pages](https://tomcat.apache.org/security.html) | `db sync` of the `fixes` dataset: the commits each lists for a CVE |
| [GitHub advisories](https://github.com/advisories) | `crosscheck` only |
