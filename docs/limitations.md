# Limitations

[README](../README.md) · **English** · [简体中文](zh-CN/limitations.md)

These limits are deliberate, so read them before relying on a result.

## Vulnerability data

### Local matching uses binwitness's version ordering

Advisory ranges in a local dataset are evaluated by binwitness's implementation of Maven and semver ordering,
the online API by OSV's own. For events at the same version, binwitness applies `fixed`, then `introduced`,
then `last_affected`. A finite `limit` is exclusive. In Maven versions, `Final`, `GA` and `RELEASE` are
padding, and `a`, `b` and `m` denote pre-release stages only immediately before a digit. Unusual version
strings can compare differently online.

Maven versions are ordered as Maven 3.9 orders them, with two exceptions. A leading `v` is dropped (`v1.2` is `1.2`),
where Maven takes it for a word. And a stage that is set apart from its number by a dot keeps its rank, as it did up to
Maven 3.8: `1.0.0.RC1` comes after `1.0.0.beta.2`, where Maven 3.9 puts it before.

### Advisory coverage is that of OSV

An advisory that names no package (GitHub "unreviewed", NVD-only CPE records) cannot be matched to a
component, and is at most a [candidate](candidates.md) for a component whose CPE or product name could be
learned. Vendor-private and national vulnerability databases are not consulted. Treat counts as a lower bound.
`crosscheck` against a commercial tool's output is the practical way to see what such a database adds.

### An advisory that names no fixed version can be reported for a later one

When GitHub's advisory says `< 4.0.0` and names no patched version, OSV has it affect every version. binwitness
ends the range at 4.0.0 in two cases: the same advisory goes on with 4.0.0 or later in another entry of the
package, or the version in use is [not from the registry](scanning.md#packages-from-elsewhere), so that the
advisory had no way to name its fix (SheetJS's `xlsx`, whose releases after 0.18.5 are not on npm).

Otherwise the finding stays, since later releases of some of these packages are affected as well and nobody
added them. Where the project did fix the flaw, that is a false positive: the advisory's own page tells.

### Candidates are read from the records' words

The text and fields of a record are matched, not understood, and some readings are known to fail.

Languages are read from the description only, not from the package name or repository a CNA's record gives,
and a language written in lower case counts only in a list of bindings. Names written like classes that are
not Java classes (TLS messages, native functions) are taken for classes the jar lacks: in the delivery of
about 1,100 jars described under [NVD candidates](candidates.md#new-cves-show-up-here-first), 8 pairs of two
records on builds of netty-tcnative are flagged so, although the records name that package.

A class the fix changed may have had another name in an older version, so a pair on an old version can be
flagged although the flaw is there; a fix that changed no Java code flags nothing; and a commit that merges
many changes is read whole as the fix.

The other way round, a pair on an old version is not flagged when its classes are there but the code the fix
changed is not yet (hutool's `StrSplitter` before it used `PatternFinder`), or when the record cites no commit
and names, besides the class the flaw is in, classes that older versions hold as well (netty's
`SslClientHelloHandler`, which 4.1.29 lacks): members of classes are not compared.

## Identification and coverage

### Ecosystems: Java (Maven), JavaScript (npm) and Python (PyPI)

OS packages, Go, .NET and native libraries are out of scope; use Trivy or Syft for an image's OS layer. Their
dependency files are named in a warning. A JDK's or JRE's own jars are skipped.

### File names in a zip that does not say their encoding

A zip marks a file name as UTF-8, or has it in UTF-8 in an extra field beside, or says nothing of its encoding. What is packed on macOS often
says nothing, and so does what is packed on Windows in the encoding of the machine. Such names are told from their bytes, for each zip as a whole:

- what is UTF-8 is read as UTF-8, unless every letter in it takes two bytes, as in French or Russian, and all of it could be Chinese in GBK as well;
- what can hardly be anything but simplified Chinese is read as GBK, with one warning for each such zip, as this is a conclusion;
- everything else is shown in code page 437, as Python does, and looks garbled. That is so for other encodings (Korean, Japanese,
  traditional Chinese, Western ones), and for Chinese where the names of a zip have a single character, or only such as
  other languages have in the same bytes, or one that GB 2312 lacks.

The extra field counts only where it has the same name as the zip itself, but for letters that the encoding of the machine lacks.

The name of a file in a zip is no evidence of what the file is: a garbled one makes its locations hard to read. But `--exclude` and
`--first-party-jar` go by the names, and have to match them as they are shown, and the jars of a Java runtime are told by the
folder they are in. What kind of file one is can depend on its folder too: `表node_modules/a/package.json`, whose first letter was taken for
the end of a folder's name, was an installed package and is a project's own file now. Names in tar, rar and 7z archives are not read in this way.

Versions before 1.23.0 showed every name of which a zip says nothing in code page 437, and on Python before 3.12 also those with the extra
field. A pattern for `--exclude` or `--first-party-jar` that was written for a garbled name has to be written with the right name now.
A review that cites a file whose path was split at a backslash in a letter is reported as changed, and has to be looked at again.
A class in a library is found by what the class says that it is called; where a code search tells the entry of one beside that, in a jar
that does not say its encoding, the entry is still in code page 437.
Where an application has two entries of one name that hold different classes, the code store can have one of them under the name of the other.

Where only one of two results could read the names, `compare` still takes some for what they say, as versions before did, and can say `fixed` of a
file that is there by its other name:

- two folders in both, of which each has the name that the other one's is misread as (`á` and `ß`, or `目录` and a folder that somebody called `─┐┬╝`);
- a single underscore within a word, which is one in most names (`my_app`), though it can be a mark for a letter;
- a folder that one and the same scan has by two spellings, since the files in its zip were packed in several encodings;
- what is left of a name behind the byte of a backslash, if what is before it is a whole name in UTF-8 or in Chinese by chance.

The other way round, a name with two underscores or more on end (`__tests__`) counts as one with marks, so that a pattern of `--exclude` for a
folder with a single letter for a name (`*/_/*`) can make `unconfirmed` of what was `fixed`.

### Identification needs a published artifact or a declaration

A private build, a fork or a relocated copy of a library with no `pom.properties` stays unidentified, unless
the same delivery also carries a copy that was identified (or `--class-search` finds it). A release that only
another repository publishes (a milestone, a vendor's own build) needs `--maven-repo`.

A public artifact that no public list has yet, or that was only ever published as a war or a zip and was changed since, is
[not asked about](network.md#maven-names-that-are-not-known-to-be-public), so its advisories are not in the result. The summary counts such names.

A few artifacts of 2005 and 2006 were published under two groupIds at once, and the hash index lists each file under
one of them. A local scan looks for the advisories of the other groupId as well when the jar's packages are
in it or both end in the same name (`hsqldb` and `org.hsqldb`); otherwise it does not report them.

Each unidentified jar states why and shows what its manifest or file name suggests (`hint`), unverified.
Classes shaded without their `pom.properties` are recognised only if the library is one of those that [say their
version](scanning.md#version-numbers-left-behind) in their own code; binwitness does no bytecode or source fingerprinting. Not
recognised that way are OkHttp 5, most releases of Jackson 1 before 1.9, and builds that strip or rewrite the resources
and constants. Special builds of fastjson (`.sec10`, `.android`) can say the number of the plain release.

Content matching compares CRC-32 values. It catches rebuilds and ordinary edits, not a deliberately forged
collision.

Jars that hold only a manifest, a license and a notice (Spring Boot starters) look alike across artifacts;
they are never matched by content and are reported as holding no code. Classifier jars (`-linux-x86_64`) are
compared only with the main artifact.

### Front-end bundles are mostly opaque

Code that webpack or rollup merged into chunks cannot be matched by hash. Ship the lockfile, or the
`node_modules` the build used, alongside the bundle. Banner comments and the [version numbers](scanning.md#version-numbers-left-behind) that some libraries carry give only
partial coverage: a library that is not named may still be in there. Recognised
bundles are counted apart (`bundled_scripts`) so that they are not taken for unknown libraries, and those with nothing beside
them that tells their contents are [named](scanning.md#vendored-javascript-files). Two kinds are not: scripts in a jar as Maven
Central has it, which are that library's own, and what rollup made of ES modules alone without making it smaller, which has
nothing in it that a bundler leaves.

Only `.js` files of 1 KB and more are looked at: not `.mjs` or `.cjs` files, not `.js.gz` files, and not scripts inside a
page. A package in `node_modules` is read from its `package.json`; one that came without it is known only by such files.

### Programs in one file

A program that was compiled together with its libraries (GraalVM's native images, Node's single executable applications,
`pkg`, Nuitka) shows nothing of them, and is passed over without a warning like any other program. Scan what it was
built from. Only [PyInstaller's](scanning.md#packages-of-a-system-installers-and-disk-images) are recognised and named.

### Build files are read, not run

Whether a project came [without what it asks for](scanning.md#dependency-files-that-are-not-read) is told from the text of
its files. What a Gradle script gets from a convention plugin, or under a configuration of a name that binwitness does
not know, is not seen: a project that states nothing else is not named when it came without its build.
`gradle.lockfile` is not read.

Nor is a version known that a BOM, a parent POM that is not among the inputs, a Gradle `platform()` or a version catalog
sets, or a script works out as it runs. The library counts as there in whichever version it is, so that a project that came
without its build can be taken for covered by the jars of another, which `taken_for_covered` tells.

A Java project's own war or jar is taken for what it delivers. A library that its build file asks for and its own archive does
not have, because the archive was built before the file was changed, is not named, and `compare` does not count it as there.

### Python support covers packages, not files

A package is what a lock file, a requirements file or its installed metadata says it is (`declared`):
installed files are not compared with the published ones, and code copied into a project is not recognised. An application
that ships its dependencies without the `.dist-info` or `.egg-info` that `pip` leaves beside each has them in the result by name
only, as [packages without metadata](scanning.md#python-packages-without-metadata), and only those in `site-packages` or `dist-packages`.
NVD candidates are not looked for in Python packages, and their findings' reachability is not analysed. There
is no option for your own packages: a private one listed like any other is looked up by name and version.

### The dependency graph is what the POMs declare

Parent POMs are followed as far as they are published, and of the profiles only [those that a build with a current Java
has](output.md#dependency-graph). What a build resolved beyond its POM (Gradle module metadata, shading) is not seen. A groupId left to a property the POM does not define is matched by artifactId only
when one jar delivered with it has that artifactId. Jars loose in a scanned directory are delivered together,
so a directory holding several applications is linked across them.

With `--lookup local` or `--offline`, published POMs are read only from the cache, which can be
[filled on another machine](network.md#machines-without-internet-access). npm and Python packages
have no edges; for those with findings, [what brings them in](output.md#what-brings-a-package-in) is told apart from
the graph.

### Unusual licenses need a human

Separate license entries are alternatives. If a single declaration has leftover text or unmatched parentheses,
binwitness uses the most restrictive license it recognizes in the full text, or `unknown` if it recognizes
none.

## Upgrade advice and reachability

### Upgrade advice is about advisories, not compatibility

It says which published version is outside the package's advisories in OSV. Whether the application builds and
runs with it, and whether the version is set by a BOM, a parent POM or another package, are not assessed, and
no finding is weighed by its reachability. A version published after the version list was read is not
considered.

### Reachability is a search of classes, not of methods

A chain means that each class on it refers to the next, not that the flawed method is called: an application
that calls one method of a library class reaches all of that class, and through it what the class refers to.
Paths are therefore far more common than calls of the flawed code: in a Spring web application of 24 jars, 7
entry classes reach 5,861 of its 10,224 classes.

Whether an attacker's input reaches the code, and whether configuration and the environment allow the flaw,
are not judged at all, and what the search does not follow is listed under
[Reachability](reachability.md#what-the-search-does-not-follow).

A finding whose fix changed no class the jar holds, and whose advisory names none, is not analysed. Only Java
is analysed. A search of methods, which would narrow the paths, is a direction for later versions.

### Reachability has known gaps, to be closed in a later version

When two components hold a class of the same name that is a target, a step to it is credited to the component
of the finding at hand, and which copy is loaded is not judged.

Classes and service files under `META-INF/versions/` are included even when the manifest lacks `Multi-Release:
true` or the runtime would ignore those entries.

A line of a service file naming a class whose name holds a combining mark or a currency sign other than `$`
names no class here, where Java would load it.

A record of an `nvd` dataset synced before 1.3.0 may lack the pull requests NVD tags as the patch until a sync
by 1.3.0 or later writes it again (when NVD changes it); `binwitness db sync nvd --full` downloads the dataset
again (about 235 MB) to write them all.

The [NVD candidates](candidates.md) take the classes a fix changed from the `fixes` dataset as it stands:
until `db sync fixes` reads again the commits an earlier version read, those of a diff that quotes a path may
rest on that version's wrong reading.

## Running a scan

### Scanning speed depends on the network

A cold-cache scan is almost entirely waiting for lookups: a war with 190 jars takes about three minutes, a
delivery with a thousand jars roughly a quarter of an hour. A connection not made within 10 seconds, or a
request that stalls for 30, name lookup included, is abandoned and retried.

Maven Central's search service, which `--class-search` relies on, holds some requests for up to a minute
before it answers; binwitness sends it two at a time and asks again after 8 seconds. A rerun from cache takes
seconds, and common libraries looked up for one delivery are already cached for the next.

### A large delivery takes minutes and memory without a network too

What does not wait for the network is mostly spent on reading the class files and on the search from each application's entry points
for what the advisories are about. Measured with 1.19.0 on 16 cores, with `--lookup local` and all datasets installed:

| Input | | Time | Most memory |
|---|---|---|---|
| `rdf4j-4.3.11.war` | 149 different jars | 12 s | 0.2 GB |
| 10 archives, 1.1 GB | 1,102 different jars, 8 applications | 2 and a half minutes | 0.7 GB |
| 19 archives, 2.2 GB | 2,045 different jars, 16 applications | 6 minutes | 1.5 GB |

Most of a scan runs on one core. `--no-reachability` leaves out the greater part of both time and memory, and the reachability with it.
A step that takes longer than half a minute says every half a minute how far it is.

### Online services can be down or rate-limited

A failed lookup is retried with backoff for about a minute and then recorded as a warning, so a scan does not
fail outright. The result is then marked `INCOMPLETE`, and `--fail-on` exits with status 4 rather than 0 when it
finds nothing, unless what is missing has [no effect on a gate](output.md#four-kinds-of-what-is-not-known). The numbers that may be too
small for it say how much was not looked up. A failure is never kept in the cache.

A host that answers nothing for a minute, or for two minutes nothing but that it is busy (HTTP 429, 5xx), is not asked for the rest one
lookup after the other. What happens is told on the error output:

- A host that has not answered in this scan is left out. A single request finds out now and then whether it answers again, and if so
  the lookups go on; what was left out until then stays left out.
- One that had answered is waited for, up to about 100 seconds more, and so is every host when others had answered and all are
  silent now. An interruption of the network of two and a half minutes therefore changes nothing in the result.
- Where one or two hosts have been given up and nothing has been heard from any since, the next ones are given up after one or two
  attempts, as there is no network then.

## MCP code access and reviews

### Masking is renaming, not anonymisation

`--code-access masked` replaces application identifiers, strings, large numbers, byte-array initialisers and
non-framework configuration keys, but class relationships, control flow and calls into public library APIs
still convey structural information about what the application does.

### Rule-based masking can miss a secret split across constants or built at run time

A credential or internal value constructed from small integers, character codes, allowlisted short tokens or
runtime concatenation may pass through the bytecode or configuration rules intact.

### `masked` loses accuracy compared to raw code

With business names, strings and configuration values removed, an assistant reading masked code has less
context for judging whether user input reaches a sink or whether a safeguard applies, and may misread a path
or need to record `unsure`.

### The public Shiro key list is short, and "not listed" does not mean safe

`get_facts` checks `shiro_cipher_key` against 22 widely circulated public keys only. A custom key that is
weak, hardcoded in a shared repository or otherwise leaked is reported as `publicly_listed: false`, which
is not evidence that the key is protected.

`found: false` means that no configured key was recognised, not that none is configured: it can be set when the
application runs. The `note` then says what `shiro-core` does without a key, by its version. It does not check
whether rememberMe is enabled, and does not change the [reachability](reachability.md) of any finding.

### Reviews are the model's opinion, not binwitness's

Even when backed by verified evidence, a review recorded via `record_review` reflects the assistant's judgment
and can be wrong: binwitness checks that a cited line, name or sentence is there, not that it proves the point.
Reviews never alter binwitness's finding counts or reachability labels.

### `unchanged` evidence does not mean that a review still holds

After a later scan binwitness compares [what a review cites](mcp.md#after-a-later-scan), not what the reviewer read without
citing it. A new caller, a new setting elsewhere or a filter that was removed goes unnoticed unless the review cites the
code, or a search, that shows it. So does a value that the cited line only names: a placeholder, a constant defined elsewhere,
or a setting that another file overrides.

Some things can be compared only by name and version. Of a package that is known from a lock file or from installed Python
metadata, a changed file goes unnoticed unless the review cites it. In a folder of loose classes where one could not be read,
a search that found nothing, or a fact that did not apply, is `not_checkable` in the next scan.

`reviews.json` carries a checksum of what each review was based on. It shows a damaged file, not a forged one: whoever can
write to the directory can write a review that looks genuine.

### Evidence from project files vouches for those files alone

When a review cites the project's files, binwitness checks that [they are as they were
scanned](mcp.md#files-that-are-as-they-were-scanned): the cited file, or all files of the directory that a name was
searched in. It does not say that the whole copy at hand is the delivery that was scanned: other files of it may
differ, and nothing is said of them. Of the packages in `node_modules` and `site-packages`, only those with findings
or candidates, and those that bring them in, have digests.

The digests are in `project-files.json`. No name and no path is in it in plain text, but the salt lies beside the
digests: whoever has the file can test whether a name or a content that they already have or guess is in it.

### A name absent from the project's files does not prove that a package is unused

`absent` looks for a name as a whole word. A name put together at run time, a command that is called
differently from its package, a file that generates code, or a module with another name than its package (known
for some thirty Python packages) escapes it. Binary files, files over 20 MB and
links that lead out of the project are not read; the evidence counts them. A file that the server may not read is no
such case: the evidence is refused.
