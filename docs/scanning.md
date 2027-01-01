# Scanning

[README](../README.md) · **English** · [简体中文](zh-CN/scanning.md)

```
binwitness scan INPUT... -o OUTDIR [options]
```

Input names and locations use the shortest distinguishing path suffix, such as `a/app.war` and `b/app.war`.
The name of the current directory stands for `.`. ZIP entry paths use `/` on every platform.
A `node_modules`, `site-packages` or `requirements` folder can itself be an input. An input that holds nothing that
binwitness identifies is named in a warning.

## Options

| Option | Purpose |
|---|---|
| `--first-party-group com.acme` | Maven groupId prefix of your own code, matched on whole dot-separated segments. Both `io.net` and `io.net.` match `io.net` and `io.net.app`, excluding `io.netty`. Repeatable. Not looked up, listed separately. |
| `--first-party-jar acme-` | jar file-name prefix of your own code. Repeatable. Any name of the same jar can match. |
| `--first-party-npm @acme/` | npm name prefix of your own packages. Repeatable. Not looked up, no components |
| `--first-party-pypi acme-` | the same for Python packages. `acme_`, `acme.` and `Acme-` mean the same prefix |
| `--public-mirror HOST` | this host has public packages only, so all that a lock file or a requirements file has from it are looked up. Repeatable. Without it, [names that are not known to be public are not sent](network.md#packages-from-a-registry-of-your-own) |
| `--public-npm NAME` | this npm package is public and is looked up wherever you have it from, such as a `.tgz` beside the project. `@acme/` means the whole scope. Repeatable |
| `--public-pypi NAME` | the same for a Python package, by its whole name |
| `--exclude GLOB` | skip locations, e.g. `*!/<registry/unrelated:*>` for one image of a multi-image tarball. A directory every file under which the pattern skips (`*/target/*`) is not walked at all |
| `--class-search` | identify rebuilt jars that carry no coordinates (see [below](#rebuilt-jars-without-coordinates---class-search)). Sends one class name per such jar to Maven Central, and asks for the coordinates its name suggests, as far as these [are known to be public](network.md#maven-names-that-are-not-known-to-be-public) |
| `--maven-repo URL` | another Maven repository that publishes releases Maven Central does not have: milestones, a vendor's or your company's own. Checked after Central, in the order given, for checksums, jar directories and POM licenses. Repeatable |
| `--product VENDOR:PRODUCT:VERSION` | what the delivered application is in NVD: its records that cover this version are listed apart from the findings. Repeatable. `binwitness products TEXT` finds the name. Needs the `nvd` dataset; see [The application itself](candidates.md#the-application-itself---product) |
| `--no-js` / `--no-licenses` / `--no-vulns` | do not look up vendored JavaScript files / licenses / vulnerabilities |
| `--no-upgrades` | do not work out [upgrade advice](upgrades.md) (saves the advisory and version-list lookups of each vulnerable package) |
| `--no-reachability` | do not search the findings' [reachability](reachability.md): every Java pair is annotated `not_analysed` (`turned_off`), class files are not parsed and no fix commit is fetched |
| `--keep-code` | keep a local code store (`<out>/code/`) alongside the scan result for MCP code inspection (the application's classes, its configuration files and start scripts, its [scripts and pages](mcp.md#scripts-and-pages), the published libraries' jars up to 512 MiB, index and deterministic masking map, so it can be as large as the delivery; cannot be combined with `--no-reachability`). See [Code access](mcp.md#code-access) |
| `--fail-on high` | exit with status 3 if anything at or above that severity is found, and with 4 if nothing is but the scan could not check everything or found nothing to check (for CI); see [below](#the-exit-status-of---fail-on) |
| `--fail-on-kev` | the same for findings that are known to be exploited (CISA KEV), whatever their severity; with or without `--fail-on` |
| `--fail-on-ignore-dev` | with `--fail-on` or `--fail-on-kev`: do not count findings that affect development dependencies alone. They stay in every output, marked. A malicious package counts wherever it is: it runs when it is installed. A dependency whose scope is not known counts |
| `--accepted FILE` | with `--fail-on` or `--fail-on-kev`: do not count the [risks that were accepted](gate.md#accepted-risks) in that file |
| `--unpacker PROGRAM` | the rar/7z extractor to use (`unrar`, `7z` or `bsdtar`); by default the first one on `PATH` |
| `--lookup auto\|local\|online` | where lookups are answered; see [Local datasets](datasets.md). Default `auto` |
| `--maven-mirror URL` | fetch Maven Central files (checksums, POMs, jar directories) from a mirror of Maven Central, for machines far from it. Hash search and deps.dev still go to their own hosts. The mirror must serve Central's files unchanged and honour `Range`, or whole jars are downloaded. The result names the mirror (`options.mirrors`, `data_sources.online`) |
| `--offline` / `--max-age H` | no network: local datasets and the response cache only / refetch online vulnerability data older than H hours (default 12) |
| `--workers N` | parallel lookups (default 16). Maven Central search gets at most two at a time |
| `--cache-dir DIR` / `--db-dir DIR` | response cache (default `~/.cache/binwitness`, or `$BINWITNESS_CACHE`) / local datasets (see [Local datasets](datasets.md)) |

### The exit status of `--fail-on`

| Status | Meaning |
|---|---|
| 0 | nothing at or above the severity was found, and all that could be identified was looked up |
| 3 | something at or above the severity was found |
| 4 | nothing was, but a lookup failed, a file or a lock file could not be read, or there was nothing to check |

A finding whose advisories state no severity (`UNKNOWN`) counts only with `--fail-on low`.

[A gate for CI](gate.md) has the whole of it: `--fail-on-kev`, accepted risks, `gate.json`, and the same gate for
`binwitness compare`, where only what is new or has become worse counts.

Status 0 speaks of what was identified. What else is in the inputs is named on the error output and does not change
the status, as it would fail every build of such a project: findings without a severity, project files that are [not
read](#dependency-files-that-are-not-read), requirements without an exact version, jars that could not be identified,
scripts whose version could not be told, [packages from elsewhere](#packages-from-elsewhere), and packages of [requirements
files](#requirements-files) of which it is not known what they bring in.

A file that will never be read, such as a rar in a test directory on a machine without an extractor, keeps the status
at 4. Leave it out with `--exclude`.

## Evidence

A component is identified on one of four grounds, the strongest first:

- `exact`: the file is byte-identical to a published artifact
- `content`: every entry in it matches a published artifact entry by entry
- `declared`: the artifact declares its own coordinates
- `trace`: nothing is left of the library but code merged or packed into something else, and that code says its version
  (see [Version numbers left behind](#version-numbers-left-behind))

File names are never turned into coordinates. Anything else is listed as unidentified, with the hints it
carries.

### Version numbers left behind

A library merged into another jar without its `pom.properties`, or packed into a script, has no file of its own to compare and
declares nothing. Some libraries say their version in their own code all the same, and binwitness reads it, also where the
packages were renamed (`shaded.com.fasterxml.jackson`):

- in jars: Jackson (`jackson-core`, `jackson-databind` and the modules of its own), Jackson 1, Apache HttpComponents 4 and 5,
  OkHttp 2 to 4, fastjson
- in scripts: angular (1.x), axios, ckeditor4, d3, dompurify, elliptic, handlebars, highlight.js, jquery, jquery-ui, lodash,
  moment, pdfjs-dist, tinymce. Scripts of installed packages are read for these from 16 KB on

A number alone is not enough: something else that only this library has must be beside it. A number that later releases kept by
mistake is left out (fastjson 1.2.77 to 1.2.80 still say 1.2.76), and so is a library of the same release that the jar
declares.

This is the weakest ground. It shows that code of that release is in the file, not that all of it is, nor that nobody changed
it: a vendor may have fixed a flaw without raising the number, and a bundler leaves out what is not used. Such components are
therefore kept apart. The summary counts them, their findings are marked `[trace]`, and the upgrade advice says so
(`known-by-a-trace`). `--fail-on` counts the findings like any others.

### Rebuilt jars and modified ones

Fat-jar builds often re-zip their dependencies: directories dropped, manifest rewritten, timestamps changed.
The file hash no longer matches, but the code is the same. binwitness reads the central directory of the
published jar (a ranged request for its last few kilobytes) and compares every entry's CRC-32 and size. The
comparison has one of these results:

- `repackaged`: only the manifest, the jar index, signatures or the Maven build metadata under
  `META-INF/maven` differ
- `differs`: classes or resources differ, and the changed, added and removed entries are listed
- `inside-published`: the jar is packed inside another jar that is itself identical to its release. Upstream
  put it there

## What is examined

### Jars

Applies to any `.jar`, and plugins and libraries packed the same way (`.hpi`, `.jpi`, `.aar`, `.nar`, `.kar`,
resource adapter `.rar`), at top level or nested in fat jars, wars, ears, zips, tars, images.

SHA-1 lookup in the local hash index when installed; for a file it does not list, on deps.dev, then on Maven
Central search.

Otherwise the jar's own `META-INF/maven/**/pom.properties`, compared with the file published under those
coordinates on Maven Central, then on the `--maven-repo` repositories: a matching published checksum makes the
identification `exact`, matching entries make it `content`. Maven Central is asked only for names and versions that [are known to be
public](network.md#maven-names-that-are-not-known-to-be-public); a jar with others is `declared`, unless one of the `--maven-repo` repositories has it.

A `.sha1` response counts only if it contains a 40-digit hexadecimal digest, including one in BSD format.

Jars and archives inside a jar are opened too. A jar that nothing identifies, inside a jar that is, counts as part of
that release when its packages are the outer jar's; otherwise it is listed as unidentified.

### Which `pom.properties` is the jar's own

When choosing among `pom.properties` files, binwitness checks every name of the same jar for
`artifactId-version` or `artifactId-version-classifier` before the extension. The longest matching artifactId
wins, with ties resolved by the longest version.

In a jar selected by `--first-party-jar`, a sole declaration matching neither the file names nor a first-party
group identifies a shaded component. The jar's own coordinate stays empty.

### Wars, and jars that were unpacked

A war, and the folder that a war or a jar was unpacked into, has no hash that a registry knows. It is listed by the
`pom.properties` that it has, each one of them, as `declared`. If it has only one, whose package is not known to be public, that is
[the application itself](candidates.md#the-application-itself---product) and no component. One that does not state a groupId, an artifactId and a version
is named in a warning and counted as a file not read.

### Renamed jars that shade other libraries

Applies to a jar with several `pom.properties`, none named after the file (renamed, and shading other
libraries).

Each declared artifact is compared with the jar entry by entry, the one named in the manifest first; the one
whose published entries all match is the jar (`content`), the others are contained in it.

### Renamed or re-zipped copies in one delivery

Applies to renamed or re-zipped copies of a jar identified in the same delivery.

Every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and size of the
identified jar: `content`, with no request.

This also holds for a copy whose only `pom.properties` is not borne out by its file name and could not be
compared with a published artifact (a library shaded into it, read offline), unless the identified jar is
another release of the artifact it declares.

A copy whose entries match jars identified as different components (releases that changed only the version)
stays unidentified and lists them in `same_content_as`.

### Rebuilt jars without coordinates: `--class-search`

Applies to jars with none of the above (Gradle builds, renamed and re-zipped), with `--class-search`.

Candidates come from three places, tried in turn:

1. a class from the jar's main package looked up on Maven Central search, narrowed to the version the manifest
   or file name suggests. A version that nothing public is known to have [is not sent](network.md#maven-names-that-are-not-known-to-be-public):
   the search is by the class alone then, and the versions are compared on your machine;
2. the artifact names the file name and manifest suggest, under the groupIds of that package and of identified
   jars of the same family (`spring-jcl` beside `spring-core`);
3. with `--maven-repo`, the artifacts Central search lists for the class, at the suggested version.

A candidate is accepted only if its published entries match the jar's (`content`); the hints themselves are
never trusted.

### Shaded jars

Extra `pom.properties` inside the jar become components contained in the jar (`contained_in`), and so do those below
a folder of it: Java agents keep what they bring there (`inst/META-INF/maven/…` of the OpenTelemetry agent), and ehcache
its private class path. So does a jar's only `pom.properties` when the jar's name does not mention it and either most of
that artifact's published entries are missing (guice carries only cglib's) or the jar holds more entries of its own than
the artifact has (a driver that bundles a compression library whole).

A build that merges jars without looking can put two versions of a library into one, each file listed twice. The version
listed last is the component: that listing is the one that Java loads. A warning names such libraries, and `merged_in_two_versions` has
each with its `version`, the `other_versions` and the jars. The other versions are not looked up. Classes that only they had are still in the jar,
so exclude the old version from the build.

### All-in-one artifacts

Artifacts such as `netty-all` are expanded by the module list in `META-INF/io.netty.versions.properties`.
Advisories are filed against the modules, so scanning `netty-all` by its own name misses them.

### npm lock files

Applies to `package-lock.json` (v1-v3), `yarn.lock` (classic and berry), `pnpm-lock.yaml`.

The packages listed are read, with dev/runtime scope where the lockfile records it (npm, pnpm).

yarn's records none. It is worked out from the `package.json` beside the lock file and those of its workspaces:
what their `dependencies` and `optionalDependencies` lead to is runtime, what only `devDependencies` lead to is
dev. `peerDependencies` lead to nothing, since yarn does not install them: a library's peer that is also among its
`devDependencies` is dev. The `resolutions` of the root `package.json` are followed, those for one package
(`express/qs`) as well. A package is called dev only when the whole project was seen. The scope stays unknown without the root
`package.json`, for what cannot be told apart, and for every package but the runtime ones when a workspace is
missing or the lock file no longer matches the `package.json` files. Yarn 2 and later adds requirements of its own to
some packages (`packageExtensions`), which the lock file does not mark: a package needed for one of those alone can
be called dev.

pnpm 9 and later state no scope per package: it is what the importers' dependencies lead to, and what pnpm
installs to run itself counts as dev.

An alias (`name@npm:other@1.0.0`) is named by the package it installs.

A lock file that was read and has no package of the registry is in `lockfiles_without_packages`: its project has none.
[`compare`](comparing.md) goes by it when the last one is gone.

Not every package is from the registry: see [Packages from elsewhere](#packages-from-elsewhere).

Inside `node_modules`, only npm's own `node_modules/.package-lock.json` counts: the lockfiles that packages
publish were never installed. Nor is a lock file inside a jar read, which was made for the jar's own scripts: those are
[looked up or named](#vendored-javascript-files) themselves. One in a war is.

### Installed npm packages

Applies to `node_modules/**/package.json`.

These are the installed packages. The lockfile of the project one is installed for tells its scope: one beside
that `node_modules`, or above it when the root `package.json` names the folder as a workspace. Without one
that lists it, the scope is unknown.

### npm packages in their archives

Applies to the `package/package.json` of a `.tgz`, `.tar.gz` or `.tar`, whatever the archive is named: what `npm pack` makes,
and what a registry, a mirror or yarn's offline cache holds.

Such a package is a component. Not listed are a `private` one, one without a version, and one that the inputs have the
project of, which is packed from that. Your own packages go by `--first-party-npm` or `--first-party-pypi`.

### Requirements files

Applies to `requirements*.txt`, `*requirements.txt` and `requirements/*.txt`, and to those that go by a shorter name
(`reqs.txt`, `dev-req.txt`, `requirement.txt`, `reqs/*.txt`) unless they turn out to be prose. The same names count with
`.lock`, as Rye has them (`requirements.lock`, `requirements-dev.lock`), but not the lock file of a Helm chart; one of Pex or Pants is not read, and
said to be so. The `.txt` files in the
folders of a `requirements/` count as well (`requirements/prod/base.txt`), except those that name the packages of a system
(`requirements/apt-packages.txt`), and so does a `.txt` file of any name that you give as an input by itself, if its lines
are requirements.

The requirements with an exact version (`==`) are read, scope unknown. Those without one are counted in a
warning and listed in `unpinned_requirements`: which version is installed is not known, so no component is
made of them. One that pip would refuse (`django 3.2.0`, without `==`)
and one whose version is yet to be filled in (`django==${DJANGO_VERSION}`) are among them. One that gives an address (`name @ https://...`, a URL or a path alone) is read as described under
[Packages from elsewhere](#packages-from-elsewhere).

What a constraints file (`-c`) states is listed whether or not a requirement asks for it: something else may have brought it
in. Its ranges are no requirements.

A file taken in with `-r` or `-c` is read whatever it is called, if it is among the inputs and at least half of its lines are
requirements. Its options for the index (`--index-url` and the like) hold for all files that are taken in together, as they do
for `pip`. It is looked for in the inputs alone: for a file in an archive in that archive, for one in an image among the files
that the last layer leaves. An absolute path is taken from the top of the image, the archive or the directory. Nothing outside
is read, and the scan does not say whether there is such a file. Symbolic links are followed as for every other file.

A file that is not there, that is no list of requirements or that is beyond the limits is named in a warning, and the scan is
`INCOMPLETE`. The limits are 16 MiB for one file, 64 MiB and 1,000 files together, and 20 steps from one file to the next. What
becomes of the packages of the other files then is under [What is sent](network.md#packages-from-a-registry-of-your-own).

Such a file may name only what the project itself uses. `pip` then installs what these packages need as well, in versions
that are written nowhere. binwitness asks PyPI what the packages of the file need on every system, and lists what the project's
files and environment do not have in [`missing_dependencies`](#dependency-files-that-are-not-read). To have these looked up,
scan the environment, or a list of all that is installed (`pip freeze`, `pip-compile`, `uv pip compile`). What the missing
packages bring in turn is not told.

Not asked about are files with hashes or by `pip-compile` or `uv`, which have everything unless they say that something was left
out (`--no-deps`, `--no-emit-package`, `--prune`), files for development, tests or documentation, and constraints. A package
whose version only a constraints file states is asked about in that version.

When PyPI does not answer, or with `--offline` when the answer is not in the cache, the `INCOMPLETE` line says of how many
packages it is not known what they bring in (`requirements_not_looked_up`). Nothing is said with `--no-vulns`, for a package
that PyPI does not have, and for an old one of which it does not say what it needs.

### Python lock files

Applies to `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml` (also `pylock.<name>.toml`).

The packages listed are read, with dev/runtime scope where the file tells:

- Pipenv: `default` and `develop`
- pdm: the `dev` group
- Poetry: every group but `main` is dev, as Poetry defines groups, one named `prod` included
- uv: what the project's dependencies and extras lead to is runtime, what only its dependency groups lead to
  is dev

Not every package is from the registry: see [Packages from elsewhere](#packages-from-elsewhere).

All but `Pipfile.lock` are TOML, which needs Python 3.11 or later, or the `tomli` package; without either a
warning says the file was not read.

### Installed Python packages

Applies to `*.dist-info/METADATA`, `*.egg-info` in `site-packages` or `dist-packages`, eggs (`.egg`, a directory or a
zip), `.whl` files and source packages.

These are the installed Python packages, in a directory or an image, with the scope told by a lockfile beside
or in their environment (`app/poetry.lock` for `app/.venv`), else unknown.

A package of conda's that was installed from the folder it was built in is one like any other, in the version installed, and
so is one that `pip freeze` lists with such a folder (`numpy @ file:///croot/numpy_.../work`), in the version that the
environment has of it.

A source package (`PyYAML-5.1.tar.gz`, or a zip) is read by the `PKG-INFO` in its one folder, unpacked or not, when the
folder is named for the name and version that the `PKG-INFO` states.

Python's own `ensurepip` holds wheels of pip and setuptools, which are listed too: only a newer Python
replaces them.

Those a Linux distribution installed under `/usr/lib` are not reported: the distribution patches them without changing
the version that advisories go by. A warning counts them, and `distribution_packages` lists them.

A version can be written in more than one way (`0.14` and `0.14.0`). It is one component, written as the
installed package has it, else as a lock file does, else as the requirement does.

### Packages from elsewhere

Applies to the npm and Python files above, which can name a package by an address instead of a version of the
registry's.

| Where the package is from | In the result |
|---|---|
| an archive at an address of its own or beside the project (`https://cdn.sheetjs.com/...tgz`, `file:lib-1.2.0.tgz`, a wheel), or attached to a GitHub release | a component like any other, by the name and version stated. If it is from beside the project, it is looked up only if the [name is known to be public](network.md#packages-from-a-registry-of-your-own) |
| a repository (`git+https://...`, `github:owner/lib`), or the archive that GitHub, GitLab or Bitbucket makes of one | not a component: a fork's name and version are its own saying, and the advisories of the registry's package may not hold for it. A warning names it, and `outside_registry` lists it |
| an archive whose version is not stated (npm until 6 writes the address alone) | not a component. A warning names it, and `outside_registry` lists it |
| a folder, a workspace or a link | not a component and no warning: it is part of the project. `from_a_folder` lists it, for [`compare`](comparing.md) |

When an installed copy or another file of the project states the version that such an entry does not, that version is
a component and no warning names the entry. `version_from_elsewhere` lists it, for [`compare`](comparing.md): the copy may
not be the one that this file gets.

A private registry or a mirror counts as a registry. Of what comes from a host that is not known as public, only [names that are
known to be public](network.md#packages-from-a-registry-of-your-own) are looked up.

Of the addresses, warnings show nothing, and [`introduced_by`](output.md#what-brings-a-package-in) leaves
out the user, the password and the query.

### Vendored JavaScript files

Applies to vendored `.js` files. Those of a package in `node_modules` count only if it came without its `package.json`, which
some products leave out of a release: with it, the [package itself](#installed-npm-packages) is listed.

A script is identified by a byte-identical match with a file of an npm release (jsDelivr). A hash hit can name
an npm release or a GitHub tag. For a tag, binwitness first verifies the file against the corresponding npm
release.

A file that differs from the published one in its line ends only, as a checkout on Windows makes it, counts as the same file where
something at the place speaks for the package as well: its name in the path or in the opening comment, others of its files beside
the script, or a lock file that asks for it. The `method` of the evidence says so, and `script_files` has the digest of the file as
delivered. Without any of these the file stays unmatched, with the package in `same_as`.

The index names one release even when many hold the same file, so the version is kept only when the releases
before and after it hold a different file, or when a lockfile, an installed package or the nearest
`package.json` above the file (that of `/opt/yarn-v1.22.19` in the Node.js images) states a version whose
release holds it. Otherwise the file is listed in `scripts_without_version` with the releases found to hold it,
and no component or vulnerability is made of it. The same goes for a file next to a release whose files jsDelivr does not list (those
over 150 MB), unless the file states its version itself.

The index names one package as well, and copies of a library are published in many. Whose a file is goes by what is around it, for
each place on its own:

- A path that names a package (`webjars/<name>/<version>/`, `node_modules/<name>/`) is tried first, and then what the file says of
  itself in its opening comment: if that release has the file, it is of that release.
- A package that has the file only among its examples, its tests, its documentation or the libraries it carries is not named, unless
  its name is in the path, a lock file above asks for it or others of its files are beside it.
- A script that a package has in a folder for the libraries of others (`vendor/`, `third-party/`, `bower_components/`), and that names
  another library at its top, is not named after the package. In a `lib/` folder, the file has to be called what that library is, too.
- Where the opening comment is about one library and no other, and the file is called what that library is, the file is a `declared`
  copy of that library, even if npm never had the version, and even beside the files of the package that the index names: a copy of
  all of slickgrid 2.4.38 has jQuery UI 1.11.3 in it. The `method` says so.
- What says that it is a part of jQuery UI or Bootstrap ("jQuery UI Dialog 1.7.2", "bootstrap-tooltip.js v2.3.1") is `declared` as
  `jquery-ui` or `bootstrap` in that version.

The version is then the one in the comment. A few releases were published with the number of an earlier one in their files, and a copy
of those is listed with the earlier number.

A file that no release has is identified by its opening comment, as `declared`, if npm has that name and version and the release has a
file of the same name; for a script that several libraries were merged into, the first comment with a version is that of one of
them, and the release need only exist. A release that npm never had, such as jQuery 1.8.0, is `declared` where the comment and the
[version number](#version-numbers-left-behind) in the library's own code say the same. Where the comment states only a version, the file's own name is tried, unless the version is one that any file
may have (`1.0`, `2.0.0`). `0.0.0` is no version: something was to fill it in. Otherwise it stays unmatched, and `script_hints` says what it calls itself (`says`) or which package has the
same file (`same_as`). The summary names the first few.

A name read from a file, its path or its comments is used only if it is in binwitness's own list of published packages or the index
named it in this scan. Others are [not asked for](network.md), as they may be the project's own, and stay in `says`.

Build configuration (`*.config.js`, `.eslintrc.js`) and plain sources under `src/`, `scripts/` or `tests/`
(outside asset and library directories, with no license notice, UMD wrapper or minification) are the project's
own and are not looked up (`project_scripts`).

So is a file that matches a release of the very project it is in: the nearest `package.json` above it has the package's
name and a version that npm does not have, and neither the file's name nor what is at the top of it says the release
that it matches (`jquery-3.4.1.min.js` does, and is jQuery). No component is made of it.

The scripts in a published jar (a web jar, the pages of swagger-ui or druid) are looked up as well. A library found there is a part
of that jar: `contained_in` names the jar, as it does for a library merged into one. In a web jar this is often the very library that
the jar is named after, which is listed twice then: most advisories name the npm package alone (`select2`, and not
`org.webjars:select2`). What nothing matches there is the jar's own: it is counted in `summary.scripts_in_published_jars` and
listed in `unmatched_library_scripts` alone. A jar with `BOOT-INF` or `WEB-INF` in it is an application: its scripts are those of what was delivered, even if the
jar is published. Each script is a request the first time, so a jar with hundreds of them takes a minute or two longer then;
`--no-js` leaves all scripts out.

Of the files nothing matches, bundler output (webpack, Vite, Parcel chunks) is listed in `bundled_scripts`,
the rest in `unmatched_scripts`. Those that could not be looked up, because jsDelivr did not answer or was not asked, are in
`unmatched_scripts` too and by themselves in `scripts_not_looked_up`. `packed_scripts` has, with their SHA-256, all that other libraries may be packed into:
these bundles, minified scripts, and those that a banner names as one library but that hold more.

What is in such a script is known in full only from the lock file or the `node_modules` that it was built from; without them,
only the libraries that [say their version](#version-numbers-left-behind) are named. Where neither is
beside or above it, nor a library that it came in, the tables, the SBOMs and `--fail-on` say that its contents are not known in full.
For a script in an archive, above it is also the folder that the archive is in, and those above that.

### Files whose extension says nothing

Applies to a file whose extension says nothing (`app.bin`, `plugin.dat`).

Its first bytes decide: a zip with classes of its own is examined as a jar; other zips, tars (also compressed with gzip,
bzip2, xz or lzma), rar and 7z archives, and Electron's `.asar` are opened. A `node_modules.asar`, as VS Code has, is a
`node_modules`. So is a program with a zip at its end opened: a Spring Boot jar that starts itself, a jar wrapped as an `.exe`.

An archive compressed in another way (zstd, lz4, lzip, `compress`), or one that was compressed once more (`app.jar.gz`),
is named in a warning and counted as a file not read.

Extensions of browsers and editors (`.xpi`, `.crx`, `.vsix`) are opened as well.

### Packages of a system, installers and disk images

Applies to `.deb`, `.rpm`, `.msi`, `.msix`, `.cab`, `.iso`, `.dmg`, `.apk`, `.aab`, `.ipa`, `.appimage` and `.flatpak` files, to
what is one by its first bytes, and to Windows installers made with NSIS, Inno Setup or 7-Zip.

They are not opened. Each is named in a warning and counted as a file not read, which `--fail-on` answers with status 4.
Unpack it (`dpkg-deb -x`, `rpm2cpio`, `7z x`), or install it, and scan the directory.

The same goes for a program that PyInstaller packed into one file. Scan the environment it was built in.
[Other programs in one file](limitations.md#programs-in-one-file) are not told apart from any other.

### Container images

`docker save` tarballs and OCI image layouts are read, packed as a tar or unpacked into a directory; each
platform of a multi-platform image is examined on its own, as far as the tar holds it (`docker save` names platforms
that it did not pack). Layers are applied in order, whiteouts included, so only files present in the final image are examined.

The packages of the operating system are out of scope. An `OUT OF SCOPE` line of the summary says so, and `images` in
`binwitness.json` lists the images. Trivy and Syft read those packages.

The runtime's own jars (`rt.jar`, `tools.jar`) in a JDK/JRE installation (a directory with a `release` file beside
`bin/java` or `lib/modules`, or one named like it) are skipped and counted. Any other jar in there is looked up, since
libraries are added to it (`jre/lib/ext/bcprov-jdk15on-1.60.jar`). One that is not identified is listed as such, unless
its classes are Java's own (`sun.*`, `com.sun.*` and the like): then it is counted with the runtime's.

### Directories and archives

Directories are walked with their symbolic links followed; a link back into a directory already walked is not
followed again.

In an archive, a link to something that the archive holds needs no mention, as that is read where it is. A link that
stands for a component and leads out of the archive (a jar, a lock file, a package in `node_modules`) is counted as a
file not read; so is a broken one in a directory or in the final image of a container. All others that lead nowhere
share one warning, those of an image none.

A directory that is linked to as a `node_modules` or `site-packages`, or as a package in a `node_modules`, is read as one:
what `"lodash": "file:./lib/lodash"` puts there, or Yarn with `nodeLinker: pnpm`. The repository's own are not listed: the
workspaces that its `package.json`, `pnpm-workspace.yaml` or `lerna.json` names, a package with `"private": true`, and a
folder with a lock file or a `node_modules` of its own that no `package.json` asks for by its place (what `npm link` makes).

Entries larger than 16 MB are read from a temporary file rather than kept in memory, and one that expands more
than a hundredfold is skipped as a decompression bomb.

Whatever is skipped (a broken link, an archive that cannot be read, a bomb) is listed in the warnings. So is an archive that was cut short: of a tar what is before the cut is read, of a zip nothing
is, as its directory is at its end.

Build caches are skipped and listed in `skipped_build_caches`: directories tagged with `CACHEDIR.TAG` (Cargo's
`target/`), `.next/cache`, `node_modules/.cache`, `.angular/cache`, `.parcel-cache` and the like, and the lists that
`apt-get update` leaves in an image (`var/lib/apt/lists`). A Python virtual
environment is read even when it carries that tag, which uv puts in each one it makes.

### Dependency files that are not read

Dependency files of other ecosystems (`go.mod`, `Cargo.toml`, `Gemfile`, `composer.json`, `*.csproj`, `conanfile.txt`,
`deno.json`, `MODULE.bazel` and others) are named in a warning and in `not_covered`, so that a result without their dependencies is not taken for a
clean one. Where a PHP project was delivered without its `composer.json`, the `installed.json` that Composer wrote stands for it.

So is a project that came without what binwitness reads its versions from:

- a `pom.xml`, `build.gradle`, `build.gradle.kts`, `build.sbt` or `ivy.xml` whose libraries are not among the jars of the
  inputs. Build the project first (`mvn package`, `gradle build`) and scan the war or the jar with its libraries in it. For
  a build that makes a jar without them, copy them beside it (`mvn dependency:copy-dependencies`). A Gradle script may also
  be named as its folder (`core/core.gradle`), and what it takes in with `apply from:` is read with it. Its libraries are
  those of `api`, `implementation`, `compile`, `runtime` and `runtimeOnly`, of the configurations that end in one of these
  (`releaseImplementation`), and of `shade`, `shadow`, `embed`, `include` and `bundle`, unless the name is one for tests,
  benchmarks, debugging, samples or documentation. A jar of your own that has its `pom.xml` in it is named as well when it
  came without most of the libraries that this asks for: what is in another application, which does not have this jar in it,
  is not what it came with. It is yours when its groupId is one of
  your own packages, or when Maven Central does not have it. An offline scan tells the latter from the
  [hash index](datasets.md), and without that only knows a snapshot for yours.
- a `package.json` with no `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml`, its own or its workspace's, and no
  `node_modules`. `npm install --package-lock-only` writes a lock file, with the versions of the day it runs. A lock file
  or `node_modules` of a folder above counts when the lock file there names the project (as a `pnpm-lock.yaml` does, and a
  `package-lock.json` for a workspace or a `file:` folder), or when all that the project asks for is there at versions it
  accepts.
- a `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, `environment.yml`, `pixi.toml` or `requirements.in` with no lock file
  made from it beside it, unless all the packages that it cannot do without are in the requirements files beside it (or in `requirements/`),
  or in one environment or one lock file of its folder or one above, where those of a folder above have to be at versions
  that the project accepts. Optional and development dependencies are not asked for.
  Nor are those that only some systems or Python versions get (`tomli; python_version < "3.11"`): of a project that has no
  others, one that is there is enough.
  Where a file does not tell what it needs (a `setup.py` that works it out as it runs), a lock file or a requirements
  file beside it is taken for it, one for tests or documentation excepted. In a source package, `requires.txt` tells what
  its `setup.py` came to.

What such a project has can also be less than what it asks for: a `package.json`, `pyproject.toml` or `Pipfile` was
edited and its lock file was not made again, or only a part of `node_modules` was delivered, the rest being packed into
scripts. The packages that a project cannot do without, and that its lock file, its `node_modules` and those of the
folders above do not have in a version that it accepts, are in `missing_dependencies`, by file, each with its range
(`null` for one that comes from an address), and on the summary's `MISSING` line. So are those that a
[requirements file](#requirements-files) leaves out. What Yarn keeps in `.yarn/cache` and `.yarn/unplugged` counts like `node_modules`.
What lies in the `node_modules` of another package is for that one and does not
count, nor does a lock file above a project that has its own, unless the project is one of its workspaces or named in it.
The requirements files and the environment of a Python project are looked at as a lock file is. A lock file that has such a package in another version is out of date: the version
in the result is the one that it states. Where the version of a package is set for everyone or for the project
(`overrides` of npm, pnpm and uv, `resolutions` of yarn, `tool.pdm.resolution.overrides`), any version counts; one that is
set for what another package asks for (`express>qs`) does not change what the project asks for. A package in the archive
that npm publishes is looked at in the same way, with the archives beside it for a `node_modules`, and a wheel for what
it requires on every system. An archive that was packed from a project of the inputs, and asks for no more than that, is
not named besides it. Development and optional dependencies are not looked for.

The archives of npm packages count for the project whose folder they are in, and for its workspaces. Those beside each
other count for one another. A folder of wheels or of source packages of Python counts like an environment of another name
for the project whose folder it is in, or else for the one beside it (`wheels/` next to `requirements.txt`): it has to have
all that the project asks for, and does not make up for what a lock file lacks.

A project that counts as covered only by a lock file, an environment or jars of another folder is in `covered_from_elsewhere`,
and in `taken_for_covered` as well when nothing says that these are for it: they have all that the project asks for, or
nearly all of a Java project's. An environment is for the project that is installed in it. The system's own, and one that
is named like an environment (`.venv`, `my-env`, `python`), is for whatever is in the image, or for the project whose folder
it is in; one of another name (`/srv/shop-1.1`) can be another application's. A
`node_modules` above is for the workspaces of its `package.json`. Jars in the folder of a Java project are for it if they
came from its build, or are in the versions that its build file states. A Java project whose jar or war is found elsewhere,
by its coordinates or its name, is in neither.
[`compare`](comparing.md) goes by them when a delivery has the project without its own.

What Go, Composer, Bundler or Cargo filled a folder called `vendor` with is passed over, going by what they leave in it or
beside it (`modules.txt`, `autoload.php`, `composer.json`). Any other folder of that name is read like the rest of the
project, though a `package.json` in it does not count as a project that came without its packages, nor the
`composer.json` of a library copied there as a PHP project.

#### Python packages without metadata

Some applications ship Python packages with the `.dist-info` or `.egg-info` removed. A folder with an `__init__.py` directly in a
`site-packages` or `dist-packages` that no metadata there gives as its own (`RECORD`, `installed-files.txt`, `top_level.txt`) is named in
`not_covered`, under `Python`, with a `/` at the end. Which version it is, is not known and not guessed, so no advisory was looked up for it.
The names are those of the folders, by which the package is imported (`yaml` for PyYAML), and one can be the application's own.

Not named: the packages that pip and others carry inside (`pip/_vendor`), names that begin with `_`, folders of tests, examples and
documentation, what a Linux distribution installed, packages of a single file (`six.py`), folders without an `__init__.py`, and packages in
a folder of another name (`pip install --target lib`). Where metadata that does not say which folders are its own matches none of them by name
(`beautifulsoup4` without a `RECORD`, whose folder is `bs4`), no folder of that `site-packages` is named, since each could be that package.

#### Source code without what is built from it

Deliveries come with a folder of source code and neither the build file nor what was built from it, and nothing in them is a project that could be
named above. What such files import says that there are libraries, so a warning and the summary's `NOT KNOWN` line name them:

- `.java` files with no build file (a `settings.gradle` alone is none) in the folder that their packages begin in or one above it, when none of
  their own packages is among the classes that were scanned, and at least one package that they import is not there either. One that only the
  runtime brings (`java.sql`) is not counted, and one of `javax` or `jakarta` is not enough by itself, since an application server has it. When a
  single package of their own is there, they count as built.
- `.vue`, `.jsx`, `.tsx` and `.ts` files, and the `.js` beside them, with no `package.json`, lock file or package in `node_modules` that
  states its version in their folder or one above it, when they import a package by its name. `utils/request` is none where the source has a
  folder of its own called `utils`.

`source_only` in `binwitness.json` has both, under `Java` and `npm`: the `folders`, each with its number of files, and the `imports`, each with the
number of files and the `first` of them as `path:line`. For Java these are packages (`com.alibaba.fastjson`), for npm names as in a
`package.json`. An import does not tell the version, and for Java not even the library, so none is made a component, and no service is asked about them.

It is read from the beginning of each file (64 KB), without compiling anything. Not told: code in folders of tests, examples, documentation, templates,
generated code and `vendor`, source in a jar (`-sources.jar`), libraries that are called by their full name or by reflection, and what a script
loads with `require` or `import()`. A build that renames packages (an obfuscator, a relocated shaded jar) leaves classes that do not match their source,
so that source which was built can be named; the warning says so.

#### Where they are named

The summary names projects and Python packages on its `NOT COVERED` line, three of each ecosystem and how many more, those nearest the top
first; `not_covered` has them all. They do not change the exit status: a repository's samples would fail every
build. Leave out with `--exclude` what is not to be scanned. `not_covered_asks` has what those of npm, Python and Java ask
for: each package with its range (`null` where the file does not state one, and for Java, whose packages are named by their
artifactId; an npm package that comes from an address has `null` as well), and `*` where a file asks for more than it names, or cannot be read. For a Java project in
`taken_for_covered` it has the few that are not among the jars, and for an npm or Python project whose lock file could not be
read, what it asks for and is nowhere else.

A Java project is matched with jars by artifactId, going by the folder and name of what its build made; where neither
tells, nearly all that it asks for has to be there, in the versions that its build file or a parent among the inputs states:
as a number or a range, in properties, in the variables of a Gradle script or of those above it, in `gradle.properties`, or
under `constraints`. A version that comes from elsewhere [is not known](limitations.md#build-files-are-read-not-run), and any will do then.
A jar is not taken for one project's when its coordinates name another's,
or when another of the same coordinates or name is nearer to it. Not expected among the jars are dependencies of the scopes `test`
and `provided`, optional ones, other modules of the inputs, and the `spring-boot-starter-*` jars, which are empty and
which Spring Boot's plugins leave out. A module that asks only for the first three is not named, nor is anything in
test data (`src/test`, `fixtures`, `testdata`). What such a starter brings, and a library that is asked for by its alias in a
version catalog (`libs.commons.text`), is not told by name: it is there when enough jars are there that nothing else asks for.

## Which coordinates name a file

The same file is sometimes published under several coordinates: a project that moved its groupId
(`com.oracle.ojdbc` and `com.oracle.database.jdbc`), a copy republished by someone else, a release that did
not change a jar. The component is named by the first of them in this order:

1. the coordinates in the jar's own `pom.properties`
2. one that matches the file name
3. one whose groupId the jar's packages are in
4. the artifact with more releases in the hash index (the line that went on publishing; only with the index
   installed)
5. alphabetical order

### When the hash index lists a republication

The hash index files each file under one coordinate only, often a republication (commons-io in a NetBeans
module, Bouncy Castle 1.38 under the old `bouncycastle` groupId), and then lists no file under the original's
version.

The jar's `pom.properties` names the original in that case, unless it names the indexed artifact itself with
another version (`7.4.1` for `7.4.1.jre8`, a snapshot).

Failing that, the file name (`bcprov-jdk14-1.38.jar`) does, when the index knows that artifact, lists no file
for that version and numbers its releases the same way; of several groupIds that publish the artifact, the one
the packages are in is taken, then one with releases before and after that version, the indexed one, the one
with more releases.

When the indexed coordinate fits the file name too (`activation-1.1.1.jar` under `one.gfw:activation`), it
gives way only if it is a one-off outside the jar's packages: the indexed groupId has no other version of the
artifact and the packages are not in it, while a groupId they are in (`javax.activation`) published earlier
versions and lists no file for this one.

A project may release the same jar again under a new version, and the index then has one of the versions. The file
name gives the version (`google-extensions-0.7.1.jar`, filed under 0.6) when the index has another artifact of that
groupId in it. Without one, a file renamed to a version that the project never had stays the release its content is.

A project that moved its groupId goes on releasing under the new one, so it stays; so does a coordinate whose
packages' groupId began later (`dom4j:dom4j` 1.6.1, not `org.dom4j`).

A file whose name stays may have been published under a second groupId that the index does not show: `hsqldb:hsqldb`
1.8.0.10 is also `org.hsqldb:hsqldb`, which the advisories are filed under. An advisory filed under a groupId that the
jar's packages are in, or that ends in the same name, counts for the component when it lists that version and the
index has no file for it there. The finding is marked with the coordinate the advisory names (`via`).

### Copies of the same release

A jar whose contents match several copies of the same release is named by the one whose packaging differs
least from it: the original, not the `commons-collections` that `org.lucee` republishes. The rest are listed
with the file (`also_published_as`), and advisories filed under any of them count for the component, marked
with the coordinate they name. Another version of the same artifact counts only when neither the `pom.properties` nor
the file name says which version the file came with.
