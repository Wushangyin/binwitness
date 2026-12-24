# Scanning

[README](../README.md) · **English** · [简体中文](zh-CN/scanning.md)

```
binwitness scan INPUT... -o OUTDIR [options]
```

Input names and locations use the shortest distinguishing path suffix, such as `a/app.war` and `b/app.war`.
The name of the current directory stands for `.`. ZIP entry paths use `/` on every platform.

## Options

| Option | Purpose |
|---|---|
| `--first-party-group com.acme` | Maven groupId prefix of your own code, matched on whole dot-separated segments. Both `io.net` and `io.net.` match `io.net` and `io.net.app`, excluding `io.netty`. Repeatable. Not looked up, listed separately. |
| `--first-party-jar acme-` | jar file-name prefix of your own code. Repeatable. Any name of the same jar can match. |
| `--first-party-npm @acme/` | npm name prefix of your own packages. Repeatable. |
| `--exclude GLOB` | skip locations, e.g. `*!/<registry/unrelated:*>` for one image of a multi-image tarball. A directory every file under which the pattern skips (`*/target/*`) is not walked at all |
| `--class-search` | identify rebuilt jars that carry no coordinates (see [below](#rebuilt-jars-without-coordinates---class-search)). Sends one class name per such jar to Maven Central, and asks for the coordinates its name suggests |
| `--maven-repo URL` | another Maven repository that publishes releases Maven Central does not have: milestones, a vendor's or your company's own. Checked after Central, in the order given, for checksums, jar directories and POM licenses. Repeatable |
| `--no-js` / `--no-licenses` / `--no-vulns` | do not look up vendored JavaScript files / licenses / vulnerabilities |
| `--no-upgrades` | do not work out [upgrade advice](upgrades.md) (saves the advisory and version-list lookups of each vulnerable package) |
| `--no-reachability` | do not search the findings' [reachability](reachability.md): every Java pair is annotated `not_analysed` (`turned_off`), class files are not parsed and no fix commit is fetched |
| `--keep-code` | keep a local code store (`<out>/code/`) alongside the scan result for MCP code inspection (classes, application configuration resources, index and deterministic masking map; cannot be combined with `--no-reachability`) |
| `--fail-on high` | exit with status 3 if anything at or above that severity is found, and with 4 if nothing is but the scan could not check everything (failed or offline lookups) or found nothing to check (for CI) |
| `--fail-on-ignore-dev` | with `--fail-on`: do not count findings that affect development dependencies alone. They stay in every output, marked. A malicious package counts wherever it is: it runs when it is installed. A dependency whose scope is not known counts |
| `--unpacker PROGRAM` | the rar/7z extractor to use (`unrar`, `7z` or `bsdtar`); by default the first one on `PATH` |
| `--lookup auto\|local\|online` | where lookups are answered; see [Local datasets](datasets.md). Default `auto` |
| `--maven-mirror URL` | fetch Maven Central files (checksums, POMs, jar directories) from a mirror of Maven Central, for machines far from it. Hash search and deps.dev still go to their own hosts. The mirror must serve Central's files unchanged and honour `Range`, or whole jars are downloaded. The result names the mirror (`options.mirrors`, `data_sources.online`) |
| `--offline` / `--max-age H` | no network: local datasets and the response cache only / refetch online vulnerability data older than H hours (default 12) |
| `--workers N` | parallel lookups (default 16). Maven Central search gets at most two at a time |
| `--cache-dir DIR` / `--db-dir DIR` | response cache (default `~/.cache/binwitness`, or `$BINWITNESS_CACHE`) / local datasets (see [Local datasets](datasets.md)) |

## Evidence

A component is identified on one of three grounds:

- `exact`: the file is byte-identical to a published artifact
- `content`: every entry in it matches a published artifact entry by entry
- `declared`: the artifact declares its own coordinates

File names are never turned into coordinates. Anything else is listed as unidentified, with the hints it
carries.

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
identification `exact`, matching entries make it `content`.

A `.sha1` response counts only if it contains a 40-digit hexadecimal digest, including one in BSD format.

### Which `pom.properties` is the jar's own

When choosing among `pom.properties` files, binwitness checks every name of the same jar for
`artifactId-version` or `artifactId-version-classifier` before the extension. The longest matching artifactId
wins, with ties resolved by the longest version.

In a jar selected by `--first-party-jar`, a sole declaration matching neither the file names nor a first-party
group identifies a shaded component. The jar's own coordinate stays empty.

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
   or file name suggests;
2. the artifact names the file name and manifest suggest, under the groupIds of that package and of identified
   jars of the same family (`spring-jcl` beside `spring-core`);
3. with `--maven-repo`, the artifacts Central search lists for the class, at the suggested version.

A candidate is accepted only if its published entries match the jar's (`content`); the hints themselves are
never trusted.

### Shaded jars

Extra `pom.properties` inside the jar become components contained in the jar (`contained_in`). So does a jar's
only `pom.properties` when the jar's name does not mention it and either most of that artifact's published
entries are missing (guice carries only cglib's) or the jar holds more entries of its own than the artifact
has (a driver that bundles a compression library whole).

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

Not every package is from the registry: see [Packages from elsewhere](#packages-from-elsewhere).

Inside `node_modules`, only npm's own `node_modules/.package-lock.json` counts: the lockfiles that packages
publish were never installed.

### Installed npm packages

Applies to `node_modules/**/package.json`.

These are the installed packages. The lockfile of the project one is installed for tells its scope: one beside
that `node_modules`, or above it when the root `package.json` names the folder as a workspace. Without one
that lists it, the scope is unknown.

### Requirements files

Applies to `requirements*.txt`, `*requirements.txt` and `requirements/*.txt`.

The requirements with an exact version (`==`) are read, scope unknown. Those without one are counted in a
warning and listed in `unpinned_requirements`: which version is installed is not known, so no component is
made of them. One that gives an address (`name @ https://...`, a URL or a path alone) is read as described under
[Packages from elsewhere](#packages-from-elsewhere).

A file taken in with `-r` or `-c` that is not among the inputs, or whose name is none of these, is named in a
warning.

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

Applies to `*.dist-info/METADATA`, `*.egg-info` in `site-packages` or `dist-packages`, and `.whl` files.

These are the installed Python packages, in a directory or an image, with the scope told by a lockfile beside
or in their environment (`app/poetry.lock` for `app/.venv`), else unknown.

Python's own `ensurepip` holds wheels of pip and setuptools, which are listed too: only a newer Python
replaces them.

Those a Linux distribution installed under `/usr/lib` are not reported, and a warning counts them: the
distribution patches them without changing the version that advisories go by.

A version can be written in more than one way (`0.14` and `0.14.0`). It is one component, written as the
installed package has it, else as a lock file does, else as the requirement does.

### Packages from elsewhere

Applies to the npm and Python files above, which can name a package by an address instead of a version of the
registry's.

| Where the package is from | In the result |
|---|---|
| an archive at an address of its own or beside the project (`https://cdn.sheetjs.com/...tgz`, `file:lib-1.2.0.tgz`, a wheel), or attached to a GitHub release | a component like any other, looked up by the name and version stated |
| a repository (`git+https://...`, `github:owner/lib`), or the archive that GitHub, GitLab or Bitbucket makes of one | not a component: a fork's name and version are its own saying, and the advisories of the registry's package may not hold for it. A warning names it |
| an archive whose version is not stated (npm until 6 writes the address alone) | not a component. A warning names it |
| a folder, a workspace or a link | nothing: it is part of the project |

A private registry or a mirror counts as a registry.

Of the addresses, warnings show nothing, and [`introduced_by`](output.md#what-brings-a-package-in) leaves
out the user, the password and the query.

### Vendored JavaScript files

Applies to vendored `.js` files outside `node_modules`.

A script is identified by a byte-identical match with a file of an npm release (jsDelivr). A hash hit can name
an npm release or a GitHub tag. For a tag, binwitness first verifies the file against the corresponding npm
release.

The index names one release even when many hold the same file, so the version is kept only when the releases
before and after it hold a different file, or when a lockfile or `package.json` in the delivery declares a
version whose release holds the file. Otherwise the file is listed in `scripts_without_version` with the
releases found to hold it, and no component or vulnerability is made of it.

A banner comment that names a release without a matching file gives a `declared` identification.

Build configuration (`*.config.js`, `.eslintrc.js`) and plain sources under `src/`, `scripts/` or `tests/`
(outside asset and library directories, with no license notice, UMD wrapper or minification) are the project's
own and are not looked up (`project_scripts`).

Of the files nothing matches, bundler output (webpack, Vite, Parcel chunks) is listed in `bundled_scripts`,
the rest in `unmatched_scripts`.

### Files whose extension says nothing

Applies to a file whose extension says nothing (`app.bin`, `plugin.dat`).

Its first bytes decide: a zip with classes of its own is examined as a jar; other zips, tars (also gzip or xz
compressed), rar and 7z archives are opened.

### Container images

`docker save` tarballs and OCI image layouts are read, packed as a tar or unpacked into a directory; each
platform of a multi-platform image is examined on its own. Layers are applied in order, whiteouts included, so
only files present in the final image are examined. Jars belonging to a JDK/JRE installation (a directory with
a `release` file beside `bin/java` or `lib/modules`) are skipped and counted.

### Directories and archives

Directories are walked with their symbolic links followed; a link back into a directory already walked is not
followed again.

Entries larger than 16 MB are read from a temporary file rather than kept in memory, and one that expands more
than a hundredfold is skipped as a decompression bomb.

Whatever is skipped (a broken link, an archive that cannot be read, a bomb, a link inside an archive) is
listed in the warnings.

Build caches are skipped and listed in `skipped_build_caches`: directories tagged with `CACHEDIR.TAG` (Cargo's
`target/`), `.next/cache`, `node_modules/.cache`, `.angular/cache`, `.parcel-cache` and the like. A Python virtual
environment is read even when it carries that tag, which uv puts in each one it makes.

### Dependency files that are not read

Dependency files that binwitness does not read (`go.mod`, `Cargo.toml`, `Gemfile`, `composer.json` and others,
and a `pyproject.toml`, `setup.py` or `Pipfile` with no lock or requirements file beside it) are named in a
warning and in `not_covered`, so that a result without their dependencies is not taken for a clean one.

So is a project that came without what binwitness reads its versions from:

- a `pom.xml`, `build.gradle` or `build.gradle.kts` whose libraries are not among the jars of the inputs. Build the
  project first (`mvn package`, `gradle build`) and scan the war or the jar with its libraries in it. For a build that
  makes a jar without them, copy them beside it (`mvn dependency:copy-dependencies`).
- a `package.json` with no `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml`, its own or its workspace's, and no
  `node_modules`. `npm install --package-lock-only` writes a lock file, with the versions of the day it runs.

The summary names them on its `NOT COVERED` line, three of each ecosystem and how many more, those nearest the top
first; `not_covered` has them all. They do not change the exit status: a repository's samples would fail every
build. Leave out with `--exclude` what is not to be scanned.

A Java project is matched with jars by artifactId, going by the folder and name of what its build made; where neither
tells, nearly all that it asks for has to be there. Not expected among the jars are dependencies of the scopes `test`
and `provided`, optional ones, other modules of the inputs, and the `spring-boot-starter-*` jars, which are empty and
which Spring Boot's plugins leave out. A module that asks only for the first three is not named, nor is anything in
test data (`src/test`, `fixtures`, `testdata`).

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

A project that moved its groupId goes on releasing under the new one, so it stays; so does a coordinate whose
packages' groupId began later (`dom4j:dom4j` 1.6.1, not `org.dom4j`).

### Copies of the same release

A jar whose contents match several copies of the same release is named by the one whose packaging differs
least from it: the original, not the `commons-collections` that `org.lucee` republishes. The rest are listed
with the file (`also_published_as`), and advisories filed under any of them count for the component, marked
with the coordinate they name.
