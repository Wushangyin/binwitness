# What leaves your machine

[README](../README.md) · **English** · [简体中文](zh-CN/network.md)

binwitness sends the following to public services:

- SHA-1 hashes of jars, and SHA-256 hashes of JavaScript files that may be copied libraries (the project's own
  plain sources and build configuration are not looked up)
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
(`--cache-dir`, default `~/.cache/binwitness`) from a connected one.

## Services contacted

| Service | Used for |
|---|---|
| [deps.dev](https://deps.dev) | jar hash to coordinates; licenses |
| [Maven Central](https://central.sonatype.com) | hash search fallback; published checksums; POM licenses and dependencies; `--class-search`; version lists for upgrade advice; the modules of a groupId for `crosscheck`; for candidates, POMs that tell a relocation or a packaging and the file listings of other modules' jars |
| repositories given with `--maven-repo` | checksums, jar directories, POM licenses and dependencies, and version lists of releases Central does not have |
| [OSV.dev](https://osv.dev) | vulnerabilities (GitHub Security Advisories and others); all advisories of a vulnerable package, for upgrade advice |
| [npm registry](https://www.npmjs.com) | published versions of vulnerable npm packages, for upgrade advice, and of packages a JavaScript file matched |
| [PyPI](https://pypi.org) | published versions of vulnerable Python packages, for upgrade advice, and what the packages beside them, and those in requirements files, require |
| files.pythonhosted.org | PyPI's file host: the metadata of a wheel, when PyPI's own answer leaves out what the version requires |
| [jsDelivr](https://www.jsdelivr.com) | JavaScript file hashes; file lists of the releases next to a match |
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
