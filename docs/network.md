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
  `--first-party-npm`, `--first-party-pypi` and `--first-party-group`, and so are [packages from a registry of your
  own](#packages-from-a-registry-of-your-own), or from a file beside the project, that are not known to be public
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
same way. A parent POM that only such a repository has told of is asked for there, and not at Maven Central, unless a jar of
the delivery is known to be from Maven Central [whose groupId goes with it](output.md#dependency-graph).

With `--lookup local` nothing is sent at all. `binwitness db sync` only downloads public datasets and sends
nothing about your files.

## Packages from a registry of your own

A lock file or a requirements file can state the host that a package comes from. If that is a [public registry or a mirror of
one](#hosts-that-count-as-public), every name is looked up. If it is any other host, a name is sent only if it is on the list of
published packages that binwitness carries: those that advisories are about and those that are used most, 37,000 of npm and
16,000 of PyPI. The name of the host is never sent.

What becomes of a package that is from another host and not on the list:

| | |
|---|---|
| nothing from that host is on the list | the host is taken for a registry of your own, and its packages for yours, as if an option had named them. They are no components. The summary has a line that counts them, with the host, and the scan counts as complete |
| the host has packages on the list as well, or the package may come from a public registry just as well (`--extra-index-url` without another `--index-url`) | the package is a component that was not looked up. The scan is `INCOMPLETE`, and [`--fail-on`](gate.md#exit-status) ends with 4 if nothing else counts |
| the host is one where anybody can put files, public or not: `github.com`, `gitlab.com`, `bitbucket.org` | the same |
| the file has the package from no host, but from an archive or a repository beside the project (`file:lib-1.2.0.tgz`, `./wheels/lib-1.2.0-py3-none-any.whl`, `git+file:///srv/lib`) | the same |
| the local advisories of that ecosystem are [installed](datasets.md) | it is looked up there, and nothing is sent |

If a scan ends `INCOMPLETE` for this reason, say what the packages are:

- `--first-party-npm @acme/` or `--first-party-pypi acme-`: they are your own.
- `--public-mirror npm.acme.example`: this host has public packages only. All of them are looked up then.
- `--public-npm NAME` or `--public-pypi NAME`: this package is public, wherever you have it from. `--public-npm @acme/` says so of
  a whole scope.

What a file says of a name holds for every copy of it in the delivery, for an installed copy does not say where it is from:

- A name that one file has from a public registry is taken for a public one, and all versions of it are looked up.
- One that a lock file or a requirements file has from a repository (`git+ssh://...`) is treated by that host as above, and one
  without a version by the index of its file.
- One that is from a folder of the project and not on the list is taken for yours. If another file asks a registry for it, it
  is a component that was not looked up.

A package whose file states no host is looked up like one from the public registry, and so is one that is only installed and
that no file says more of. This holds in these cases too, where the packages are public ones as a rule. If yours are among them, name
them with `--first-party-npm` or `--first-party-pypi`:

- An installed copy whose `direct_url.json` leads to a file, as when an image was built from wheels that were copied into it.
- A requirements file with `--no-index` or with `--find-links` and a folder, and a `uv.lock` whose registry is a folder.
- An old `yarn.lock` with an offline mirror, which has the name of the file alone.
- A requirements file whose own index is stated in a file that it takes in and that [was not read](scanning.md#requirements-files).
  The scan is `INCOMPLETE` and names that file.
- A registry that only settings name, such as `.npmrc`, `pip.conf` or a table in `pyproject.toml`. They are not read for it.

If no registry has a name that was asked about, the end of the summary lists it, with the option that
keeps it here the next time. A name that a published file has told of, such as the POM of a library, is not listed: it is not yours. `names_not_published` in `binwitness.json` has all of them, and `kept_back` the packages that were
not sent.

### Hosts that count as public

- npm: `registry.npmjs.org`, `registry.npmjs.com`, `registry.yarnpkg.com`, `npm.jsr.io`, `registry.npmmirror.com`,
  `cdn.npmmirror.com`, `registry.npm.taobao.org`, `registry.nlark.com`, `r.cnpmjs.org`, `registry.cnpmjs.org`,
  `npmreg.proxy.ustclug.org`
- Python: `pypi.org`, `files.pythonhosted.org`, `pypi.python.org`, `test.pypi.org`, `test-files.pythonhosted.org`,
  `download.pytorch.org`, `www.piwheels.org`, `pypi.nvidia.com`, `pypi.ngc.nvidia.com`, `pypi.anaconda.org`,
  `pypi.tuna.tsinghua.edu.cn`, `pypi.douban.com`, `pypi.doubanio.com`, `pypi.mirrors.ustc.edu.cn`
- mirrors of both: `mirrors.tuna.tsinghua.edu.cn`, `mirrors.aliyun.com`, `mirrors.cloud.tencent.com`, `mirrors.tencentyun.com`,
  `mirrors.huaweicloud.com`, `repo.huaweicloud.com`, `mirror.baidu.com`, `mirrors.163.com`, `mirrors.volces.com`,
  `mirrors.ustc.edu.cn`, `mirrors.bfsu.edu.cn`, `mirror.sjtu.edu.cn`, `mirrors.zju.edu.cn`, `mirror.nju.edu.cn`,
  `mirrors.pku.edu.cn`, `mirrors.sustech.edu.cn`, `mirrors.hust.edu.cn`, `mirrors.jlu.edu.cn`, `mirror.lzu.edu.cn`,
  `mirrors.cqu.edu.cn`

## What a scan has sent (`requests.jsonl`)

Every scan writes `requests.jsonl` into its output directory: one line for each request, in JSON. The last line of the summary
counts them (`sent out`), and `summary.requests` has the numbers. Of requests without a usable answer it says how many there are: whether
the service got them is not known.

| Field | |
|---|---|
| `time`, `service`, `method`, `url` | when it was asked for the first time, of which host, and the address |
| `body`, `range` | what was sent with it, if anything |
| `names` | the packages, classes and groupIds that the request names. Empty for a hash or the number of an advisory; `null` if binwitness cannot tell |
| `for` | what it was asked for: a file of the delivery, a component, a finding |
| `answer` | `network`, or `cache` if an earlier scan had asked and nothing was sent now; `none` if there was no answer, or none that could be used, such as an error of the service or of a proxy |
| `status`, `attempts` | the HTTP status, and how often it was sent |
| `redirected_to` | where the service sent the request on to |

A scan that is broken off leaves `requests.unfinished.jsonl` instead, beside the result of the scan before it.

Of an address with a user and a password these are left out. The file names what is in the delivery, so treat it like the
result. What other commands send is not in it: `crosscheck` sends the CVE and GHSA numbers of the other tool's findings, and the
groupId of a Java component that GitHub's advisories do not settle.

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
(`--cache-dir`, default `~/.cache/binwitness`) from a connected one, and scan with `--offline`. Without that option the
scan first tries to reach the services. The first connection that is not made is told at once on the error output, with the host's name, and is
tried again. That there may be no network, and that `--offline` is the option for it, is said only after no host has answered for about a minute, or at the end.
Where none of them answers, the scan ends within about two minutes and is marked `INCOMPLETE`
([what is waited for](limitations.md#online-services-can-be-down-or-rate-limited)).

The datasets hold neither licenses nor published POMs. What an offline scan lacks of them can be looked up on another
machine and brought back:

```
binwitness cache wanted result -o wanted.txt                       # where the scan ran; result is its output directory
binwitness cache fetch wanted.txt -o answers                       # on a connected machine; needs no dataset
binwitness scan INPUT... -o result --offline --cache-dir answers   # where the scan ran, with the directory brought back
```

`wanted.txt` is a text file with one Maven artifact per line: `groupId:artifactId:version`, then what is missing. That is
`license`, or `pom` for the published POM, which tells the dependencies of a jar that carries no `pom.xml`, and with its
parents what they add to those of one that does. The list names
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
| [Maven Central](https://central.sonatype.com) | hash search fallback; published checksums; licenses and dependencies from POMs and their parents; `--class-search`; version lists for upgrade advice; the modules of a groupId for `crosscheck`; for candidates, POMs that tell a relocation or a packaging and the file listings of other modules' jars |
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
