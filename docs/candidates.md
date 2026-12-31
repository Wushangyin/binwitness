# NVD candidates

[README](../README.md) · **English** · [简体中文](zh-CN/candidates.md)

A finding is an advisory that names the component's package. Some CVEs never get one: GitHub leaves its
advisory unreviewed, or has none, and NVD describes the CVE only by product, as a CPE (`vendor:product`) with
a version range. binwitness links a package to a CPE when the CVEs OSV attributes to the package show it, and
lists the CPE's other NVD records that cover the component's version as candidates. In [the example
scan](output.md#the-terminal-summary), 22 of the 34 components have a learned CPE, and two records come up:

- CVE-2023-35116 on jackson-databind 2.9.10, through the CPE `fasterxml:jackson-databind`. 77 of the package's
  77 CVEs with a CPE carry it. NVD marks the record as disputed: the vendor does not accept it as a
  vulnerability.
- CVE-2026-62380, through `netty:netty`, the one CPE NVD uses for every netty module. The record's text names
  the module, `io.netty:netty-codec-socks`, so the 16 other netty modules are left out. It stays on netty-all,
  whose jar holds the two classes the record names, and reaches the netty-codec-socks inside netty-all by
  name: that module has no CVE of its own to learn a CPE from.

## How a CPE is linked with a package

A CPE is linked with a package when all of these hold:

1. it is on at least 30% of the package's CVEs that NVD gives a CPE, and on at least half as many as the
   package's most frequent CPE (one product can go by several names);
2. at least half of its CVEs that OSV attributes to any package belong to the package's project or a
   subproject of it (for Maven, the groupId cut to its first three parts, so that `org.apache.tomcat.embed`
   counts as Tomcat's; for npm, the scope): a product that bundles libraries collects the CVEs of many
   projects;
3. it is on at least a quarter of the project's CVEs that NVD gives a CPE;
4. of the package's CVEs that carry it and give versions on both sides, on at least half NVD's versions for
   the CPE meet OSV's for the same package and ecosystem. They share a fix or a version either side names (a
   bound or a listed version) that both cover. A product that bundles the package numbers its own releases (a
   suite at 10.x shipping a library at 2.x), and no version of the package falls in them. The summary counts
   the links refused this way.

Package names are never compared with product names. A package with no such history gets no candidates, and
the summary counts it as not checked. A link learned from a single CVE is marked as resting on one CVE, the
weakest kind.

## Relocated artifacts

An artifact relocated to new coordinates is the same library published on under them, and a CPE learned for
either stands for both: `com.mysql:mysql-connector-j` has too few CVEs of its own to learn one, and
`mysql:mysql-connector-java`, which it took over from, has plenty.

Only the last POM of the old coordinates says so (`<distributionManagement><relocation>`), and that version
has no jar. binwitness reads it (and, for the other direction, the component's own) for a package OSV has
advisories for under the same artifactId and another groupId, or under one that differs only in how far its
last word goes (`-j`, `-java`), and only when that package has a CPE the component lacks.

Such pairs are reached by a "link learned for relocated coordinates"; `learned_for` and `relocated_by` name
the package the link was learned for and the POM that says it moved. The summary counts the POMs that could
not be read; in an offline scan those are the ones not in the cache.

## Records left out

A record is left out when:

- NVD rejected it;
- an advisory in any installed OSV dataset attributes the CVE to a package (withdrawn advisories included; for
  another module of the component's project, see [below](#cves-attributed-to-another-module), and for other
  versions of the package [further below](#versions-that-nvd-includes-and-osv-does-not));
- the scan already reports it, under its own id or an alias;
- its CPE is for another language runtime (`target_sw` such as `node.js` on a Maven package).

Records NVD marks as disputed are kept and flagged. A CPE that NVD lists only together with another product (a
platform) is marked as conditional, including when one node requires both. When several matches cover a
version, an unconditional match takes priority, then one with an explicit start.

## CVEs attributed to another module

OSV often attributes a CVE to another coordinate of the project only: the release as a whole, a POM or a
distribution without a jar (`org.apache.tomcat:tomcat`), the name a module had before or got later
(`spring-cloud-gateway-server-webflux`), or the module the flaw is in, while the delivery holds a jar that
bundles it (the classes of `tomcat-catalina` inside `tomcat-embed-core`).

Such a CVE is looked at for a Maven component when the OSV advisory for that coordinate covers the
component's version, and

- the CPE linked with the component leads to it, or a CPE in the CNA's record while NVD has not analysed it
  (groupIds alike in their first three parts), and OSV lists the version itself, not only a range around it, or
- the coordinate has the component's groupId. A module that was renamed, or split from another, has none of
  the CVEs that a CPE is learned from.

The component's own module is left out of this where OSV has judged it: when the advisory lists another build
of it (`bcprov-jdk18on` for `bcprov-jdk15on`), that build's versions decide.

A name that a project gave up long ago is often listed from the first version on and without an end
(`io.netty:netty`), which covers every later version too. It is not counted for a version where the range of
another module in the advisories ends on the same major line, at that version or before (`netty-codec` at
4.1.68), unless the version itself is listed.

Whether the coordinate publishes a jar at that version is read from the hash index and, for a version the
index lacks (it records one coordinate per file, so a version republished elsewhere has no file under its
own), from the `<packaging>` of that version's POM; in a `local` scan, from the cache only. That there never
was such a version is concluded only from an index that is not older than the version.

### What makes it a candidate

One of these, which `sibling_evidence` tells:

| `sibling_evidence` | What places the flaw in the component |
|---|---|
| `fixed_classes` | its jar holds classes that the fix changed, and that are the other module's own where that has a jar |
| `named_classes` | the same of the classes that the record names |
| `listing` | its jar holds at least half of the other module's classes; where neither of the above tells |
| `another_build` | the advisory is about another build of the component's own module |
| `modules_named` | the record or the vendor's advisory names the component's module |
| `fixed_classes_not_in_sibling` | its jar holds classes that the fix changed and the packages of all the others, and the other module's jar holds none of them |
| `fixed_classes_only` | its jar holds classes that the fix changed and the packages of all the others, and the list of the other module's classes could not be read to compare them. The weakest; flagged `sibling_not_compared` |

The other module's classes are read from its jar in the delivery or the file listing of its published jar
(read with range requests). Where they were not compared, or the other module has none of the classes of the fix,
the pair is not made when something speaks against it: the vendor says that the version is not affected, the
record or the vendor names a module that is neither the component's nor the advisory's, a finding places the CVE
on another module of the delivery, or OSV attributes it to a module with a jar as well (`tomcat` with
`tomcat-embed-core`).

The vendor also names a module with the Maven coordinates that its CVE record gives (`packageName`), if the
versions beside them hold the component's. CVE-2026-23903 is on `shiro-spring` in OSV and on `shiro-web` in the
record of Apache. That does not count where the classes of the fix are known and the component's jar has none of
them: CVE-2025-33042 is on `org.apache.avro:avro` in the record, and what was fixed is in `avro-compiler`.

A class the record names that the module does not have says nothing: netty-codec holds the base class a flaw
of netty-codec-mqtt goes through. When the classes it names are the module's and the jar holds none of them,
classes of the fix the jar shares with the module say nothing either. A name that is not known to be a class of the
project does not count against a jar that holds all the fix changed: records name the classes an exploit uses, too.

Where the other module has no such classes, or they could not be read, each commit of the fix is looked at by
itself:

- One that other CVEs cite as well does not count, as one commit of a release can fix a dozen flaws.
- One that changed no class of the jar says nothing. It may be for another line of versions.
- Of one that did, the jar must have the packages of all the classes. The fix of CVE-2021-21295, a flaw in HTTP/2,
  changed the decoder of HTTP/1 as well, which `netty-codec-http` 4.0 has; it has no package of HTTP/2.

For a coordinate without a jar that a CPE leads to, a class of the fix in the jar is enough.

Commits of another line of the project, whose packages the jar has none of (Netty 3's `org.jboss.netty` for
`io.netty`), say nothing.

### What such a pair records

Such pairs have `basis` `sibling`, the coordinates OSV attributes the CVE to (`attributed_to`), whether one
of them has a jar (`sibling`: `aggregate`, `umbrella` for one without a jar, `unknown`), `sibling_evidence`,
and OSV's versions for that coordinate (`versions_from` `osv`).

The pairs that a CPE leads to and that were not made are counted in the summary's `pairs_left_out`, by these names, and
in a warning, in words:

- `sibling_classes_not_in_jar`: the jar lacks the classes that the CVE or its fix is about, or most of that module's classes
- `sibling_not_read`: its POM or listing could not be read; offline, the warning says how many an online scan
  can tell
- `sibling_not_told`: nothing tells, as no POM is published or the component's own entries are unknown
- `sibling_module_undetermined`: nothing tells which module of the project the CVE is in
- `sibling_on_another_module`: the CVE is placed on another module

`siblings_not_read` counts the POMs and listings not read, and `pairs_not_told_because` says why nothing could
be told of a pair: `offline`, `name_not_sent`, `unreadable`, `failed`, `not_published` or `jar_not_opened`. The
summary gives their number beside the candidates. A pair is one advisory and one component.

## Advisories that nothing places

Of some advisories on the project nothing tells which module has the flaw. CVE-2022-22947, known to be
exploited, is one: OSV attributes it to `org.springframework.cloud:spring-cloud-gateway`, a POM without a jar,
and the delivery holds `spring-cloud-gateway-server` 2.2.9. No module is guessed. The advisory is told of apart,
neither as a finding nor as a candidate: it is in no count of vulnerabilities or candidates, and no gate sees
it.

```
not placed   2 advisories on projects that the delivery holds modules of, where nothing tells which module has the flaw; neither findings nor candidates: org.springframework.cloud:spring-cloud-gateway: CVE-2022-22947 (known to be exploited), CVE-2021-22051 (unplaced_advisories in binwitness.json); 8 others only counted, each with the reason (unplaced_advisories_not_listed there)
```

`unplaced_advisories` in `binwitness.json` has a row for each coordinate that advisories are on (coordinates
that share a CVE are one row): what is known of its jar, the CVEs with OSV's versions, the modules delivered of
the same groupId, and whether these are of the same project. That is told by the parent POMs, where a parent with
a version of its own, which stands above unrelated projects, does not count; a build that
states no parents, such as Gradle's, leaves it open, and those rows come after the certain ones. In both
groups those with a CVE that is known to be exploited come first. [`report`](output.md#reporthtml) has them in the
section on candidates, and the MCP server's `list_candidates` gives them.

A groupId can hold the modules of many projects, whose advisories cover each other's versions by chance. The
rest is therefore only counted, each advisory in `unplaced_advisories_not_listed` with the first `reason` that
applies:

| `reason` | Meaning |
|---|---|
| `told_already` | the CVE is a finding or a candidate in this result |
| `version_not_affected` | its record or the vendor's advisory says that the version is not affected, or it covers the version only under a name given up long before, where the range of another module ends by then |
| `module_delivered` | the module it is about was delivered, in a version that it does not cover |
| `names_another_module` | its record or the vendor's advisory names another module |
| `fixed_classes_not_delivered` | the classes that its fix changed, or that its record names, are not in the jars delivered |
| `range_from_the_first_version` | it covers the version only by a range that names no line of versions |
| `jar_not_delivered` | the module it is about has a jar of this version, which was not delivered |
| `no_jar_of_this_version` | the module it is about has jars, and none of this version |
| `another_project` | by their parent POMs, by the versions published of each, or by another module delivered, it is about another project of the groupId |

A CVE that is known to be exploited is no exception to these.

## Versions that NVD includes and OSV does not

Where OSV attributes a CVE to the component's own package, OSV's versions decide, as they are right more often
than NVD's. Where NVD's range holds the component's version and OSV's does not, the pair is a candidate with
`basis` `ranges_differ` only when all of these hold:

1. OSV's advisories for the package are valid, all their ranges can be read, and none covers the version;
2. NVD's range covers it without a condition such as a platform;
3. that range begins on the version's own major line, or the vendor's record says itself that the version is
   affected;
4. the vendor's record does not say that it is unaffected (a default status is not taken as saying so);
5. OSV does not tell better where the flaw begins or ends on that major line. It does where GitHub published the
   CVE's record as well, and
   - OSV's range on the line begins after the version, and NVD's begins just with the line (`1.0.0`):
     CVE-2026-39865 on `axios` is in the HTTP/2 that came with 1.13.0; or
   - OSV's range ends on the line by that version, and NVD's begins before that end: CVE-2021-32640 on `ws` was
     fixed in 5.2.3 as well as in 6.2.2, and NVD has the latter alone.

`osv_versions` and `cna_versions` stand beside NVD's `versions`, so that the three can be compared. For
CVE-2025-31651 on tomcat-embed-core 9.0.41, NVD and the vendor begin with 9.0.0, and OSV with 9.0.76. The pairs
that fail a condition are counted (`osv_range_differs` in `pairs_left_out`).

## Corroborated pairs

A pair is marked `corroborated` when it stands on more than the learned link. All of these hold:

1. a record states where the affected versions begin, on the component's own major line: NVD's range, the
   advisory the pair's versions are from, or the CNA's own record when all of it is about one product (NVD
   often writes one range across the lines the CNA lists apart, `8.5.0` up to `9.0.121`). A range open at the
   bottom covers an old version without anyone having said so of it;
2. nothing points elsewhere: the record is not disputed, the pair is not conditional, and it carries none of
   the flags below;
3. one of these places the flaw in the jar, and `corroborated_by` tells which:
   - `fixed_classes`: the jar holds classes changed by the commits the record cites as the fix (those NVD
     tagged as the patch, or the CNA's when NVD has not analysed the record), and the link does not rest on
     one CVE. For a `sibling` pair they are classes of the module OSV names, and any commit the record cites
     will do: the advisory OSV holds already places the CVE in the project;
   - `vendor_advisory`: the vendor's own advisory names this very module, and the jar is not known to lack the
     classes of the fix.

Of the candidates of seven deliveries (3,627 pairs), 407 pairs are corroborated, 371 by the classes of the fix
and 36 by the vendor's advisory. 292 of them are on `tomcat-embed-core`: 37 Tomcat CVEs, those of 2026 that no
reviewed advisory names yet and older ones OSV places on `tomcat-catalina` or `tomcat-coyote`, each with the
versions a record lists and classes its commits changed.

Of the CVEs Apache lists for the Tomcat versions in those deliveries, 56% are findings and 93% findings or
corroborated candidates.

A corroborated pair is still a candidate, kept out of the finding counts: no reviewed advisory names the
package, and class members are not compared, so a fix to code that an old version does not have yet reads the
same. `summary.candidates` counts them (`corroborated`, `pairs_corroborated`, `pairs_corroborated_by`), and
`candidates.csv` has the column.

## Modules a record names

The record's text is read for what it names. When it names Maven modules of the package's project, by
coordinates (`groupId:artifactId`), by an artifactId that carries a build (`bcpkix-fips`, `bcpkix-jdk18on`) or by
the folder of a source file (`aws-android-sdk-core/src/main/java/...`), the candidate is kept to those modules, in whichever build the scan has: it reaches them even where no CPE
could be learned for them, and leaves out the project's other modules, except a jar that holds a class the
record names (an all-in-one jar).

A build or a folder named on its own is placed by the groupIds that OSV and the jars at hand know for its module, and the
hash index when it is installed; one that cannot be placed is ignored. A module that the package's own name
begins with still counts for it (`bc-fips`, the provider of the FIPS edition, for `bcprov`), so a near miss
keeps a pair rather than drops it.

An artifactId named without a build (`camel-http`) takes nothing out: such a record often names the path a
flaw is reached through, while the flaw lives in a shared module. The summary counts the pairs left out.

## Flags

Five things are flagged, never acted on.

### Same flaw as a finding

The record cites a CVE of one of the component's findings, or that finding's record cites the candidate (a
copy of a flaw in another product gets a CVE of its own).

### Names only another language

The record names a binding in another language (the Go client, the C library) and none in the package's own.
In a list of bindings a language counts however it is written ("go bindings", "nodejs and D lang bindings"),
JavaScript included, which elsewhere in the record of a Java library is too common to tell anything. Java ME
is another language.

### Named classes not in this jar

The record names classes (`org.example.Foo`, or a name of three or more words such as
`UrlFilenameViewController`) and the jar holds none of them. Case is ignored and relocated (shaded) copies
count.

When the jar holds one of them, the others are not listed: a record often names a JDK class or one of the
application's beside the flawed one. Classes of the Java platform (`OutOfMemoryError`) are never missing.

A two-word name counts as a class only when some jar of the scan has a class by that name, and counts as
missing only when the record names a member of it (`HTTP2Flusher.terminated`) or the fix changed it:
`WebFlux` is a product.

A library shaded into another jar (netty-codec-mqtt inside netty-all) holds classes in the package whose
folders include every word of its artifactId (`io/netty/handler/codec/mqtt`) and its subpackages. The deepest
matching package wins. A class with no unique match may belong to any shaded library and counts as missing for
none.

A class can also be missing because the record names one of another library (a gadget in a deserialization
flaw), or one that came in a later version than the one in use; then the flaw is not in this version either.

### The vendor's advisory names another module

With the `spring` dataset installed, Spring's own advisory of the CVE names modules of the project, and not
this one.

The modules it names are reached by name, as if the record named them, but no pair is left out for it: a
vendor may name the module a feature is used through rather than the shared one the fix changed (the fix of
CVE-2025-41232 changed only `spring-security-core`; the advisory names `spring-security-aspects`). Of the
Spring advisories that name modules and that OSV attributes too, 23 of 137 name none of the packages OSV does
(October 2026).

### None of the classes its fix changed in this jar

With the `fixes` dataset installed, the GitHub commits the record cites in the project's own repository are
read for the main-code classes they modified, deleted or renamed (by their names before the fix; from the
commits NVD tagged as the patch when it tagged any), and the jar holds none of them.

Java files count under `src/main/` in `java`, numbered Java or JDK directories (such as `java17` or `jdk1.4`),
`kotlin`, `groovy` and `scala`, and under top-level `java/` in Ant builds such as Tomcat's. Templates in
`resources` or `webapp` are excluded.

For a record NVD has not analysed, the commits its CNA's record cites count in the repositories that the CVEs
OSV attributes, under the same product name, cite; for Apache Tomcat, the commits its security pages list for
the CVE count as well.

For a CVE OSV attributes to a module of a project it knows other modules of (one that reaches another module's
jar, above), the commits its OSV advisory and NVD record cite count when NVD tagged them as the patch or
another advisory of the project cites their repository.

Multi-release and relocated copies count, and so do classes a shaded library may hold as above. Classes the
fix added are listed apart and not looked for, since an affected version lacks them.

A jar that holds some of the classes is not flagged: a fix often changes a class every module shares as well.
A class can also be missing because it had another name in an older version, and a commit cited as the fix is
not always the fix itself.

In the candidates of the delivery [below](#new-cves-show-up-here-first), 102 of 656 pairs were flagged; none
of the 73 of them judged on review was real or plausible. Of the 70 pairs that Apache Tomcat's records reached
in three deliveries, the 39 on a module the fix did not change were flagged, and none of the others.

## Reading candidates

Candidates are leads for manual review. A CPE names a product, and a product can be wider than the component:
one CPE may stand for every module of a framework, as with netty above, or for a vendor's drivers in several
languages. They are not counted with the findings, do not take part in `--fail-on`, and are left out of the
SBOMs and `vulnerabilities.csv`. An assistant's judgement of one can be recorded as a
[review](mcp.md#reviews).

They are written to `binwitness.json` (`candidates`, and the evidence of each link in `candidate_links`) and
to `candidates.csv`.

In `candidates.csv` the learned-link column reads like `3/6 / 3/4 / 3/6; versions meet on 3 of 3`: the
package's CVEs with the CPE out of those with any CPE, the CPE's attributed CVEs of the same project out of
all its attributed ones, the same as the first for the whole project, and on how many of the CVEs it was
learned from that give versions on both sides the versions meet. The next column lists the CVEs the link was
learned from.

Further columns say how the pair was reached (a learned link, one learned for relocated coordinates, a CVE OSV
attributes to another module, a learned link where NVD's versions and OSV's differ, named in the record, named
in the vendor's advisory, or one of the ways of the [CNAs' records](#before-nvd-the-cnas-records)) and whose
versions decided it, name the CNA,
the product its record names and the day it published the record, list the modules the vendor's advisory names
and the classes the fix changed (with those the jar holds, and the commits they were read from), and give the
flags. The last ones say whether the other module's classes could not be read, and give OSV's and the CNA's
versions where they differ from NVD's.

## The application itself: `--product`

What was delivered is often a product with CVEs of its own. An advisory names a package, so it reaches the application only
where that is published as one, and NVD's records are looked up only for the products that components are linked with. The
summary says so where the application was not looked up as a product:

```
application  none of the components is known to be the application itself; NVD's records about a product were looked up only for the 6 that components are linked with
             if NVD has it as a product, --product vendor:product:version checks that (binwitness products TEXT finds the name)
```

What the application is, is told by where things lie: what holds a `BOOT-INF` or a `WEB-INF`, first-party jars, and a jar that
is all there was to scan. Nothing is said of it where it is a component with a linked CPE, nor where only libraries were
delivered. The same sentence is in `components.csv` (`vulnerabilities as a product`), in `summary.application` of
`binwitness.json` and in the MCP server's `overview`.

The application's own coordinates are a component only if its package is [known to be public](network.md#maven-names-that-are-not-known-to-be-public):
then there may be advisories of it, as there are of `org.apache.activemq:activemq-web-console`. The package that nobody published is
not listed among the components, where nothing could ever be found for it. It is in
[`applications`](output.md#binwitnessjson) of `binwitness.json`, and a jar in `first_party` too. It stays a component if it has a
finding all the same, or if vulnerabilities could not be looked up, for that has to be told. As a library of another application
it is a component there. If the coordinates of several packages lie in a war, nothing tells which are its own, and all are components.

What NVD calls an application is never guessed from its name, as names collide. You name it:

```
$ binwitness products xxl
    24 records  xuxueli:xxl-job
     2 records  xuxueli:xxl-api
...
$ binwitness scan delivery.zip -o out --product xuxueli:xxl-job:2.4.0
...
product      xuxueli:xxl-job 2.4.0, named by the user: 11 of its 24 NVD records cover this version, not counted above: critical 1, high 4, medium 5, low 1
             of these: by a range without a first version 8
```

`--product` takes `vendor:product:version` or a CPE 2.3 name, and can be given several times. It needs the `nvd` dataset. A
name that the dataset does not have is refused, with similar ones: no records would look like no vulnerabilities. So is a version
that cannot be compared with the ranges of the records, such as `9,4,0` or `release-9.4.0`.

What is found is a group of its own, `products` in `binwitness.json`: it is not counted with the findings, does not take part
in `--fail-on` and is not in the SBOMs, as NVD's ranges are often wider than what is affected. In `vulnerabilities.csv` its
rows say `product named by the user` in `affects`, and [`upgrades.csv`](upgrades.md#products-that-you-named) has a step for it,
with the version to go to as far as NVD's ranges tell. Each record has the ranges that cover the version and what to look at:

| Flag | Meaning |
|---|---|
| `no_first_version` | the range states no first version, so that it covers every older one whether it was affected or not |
| `only_together_with_another_product` | NVD lists it only together with another product, or running on a platform |
| `disputed` | the CVE is disputed |

A record that is a finding or a candidate of a component as well names that component (`also_of`), and stays one row in
`vulnerabilities.csv`. Records that state no version are listed apart (`records_without_version`). Whether the application's
code reaches the flaw is not analysed for a product. [`compare`](comparing.md) compares what two scans found for a product
that is named in both.

## New CVEs show up here first

Candidates are also where a new CVE shows up first. A CVE is often published with a CPE weeks or months before
an advisory names its package.

In the candidates of one delivery of about 1,100 jars, scanned in late October 2026, 37 records were judged
real or plausible on review for at least one component; 30 of them were published from June 2026 on, and 36
had only an unreviewed GitHub advisory. The CNAs' records brought 64 more that NVD had given no CPE yet, 47 of
them published in October 2026; of the 40 judged on review, 32 were real or plausible for at least one
component.

## Data used

Candidates come from local copies, in every lookup mode: the `nvd` dataset and the OSV dataset of each
ecosystem (`binwitness db sync nvd vulns`), and the `cvelist` records, the `spring` advisories and `fixes`
when installed. Only the POMs that tell a relocation or a packaging, and the file listings of the jars of
other modules, are read from the Maven repositories, or from the cache in an offline scan.

An online scan takes its findings from the online services and its candidates from these copies. Their dates
are given in the summary and in every row of `candidates.csv`. Without the copies, the summary says candidates
were not checked, never that there are none. NVD records still awaiting analysis have no CPE yet; the summary
counts them by status.

## Before NVD: the CNAs' records

NVD gives a record its CPEs days to months after the CNA (the organisation that assigned the CVE: Apache,
GitHub, VulnCheck and some 500 others) published it, and defers many for good. Until then the CNA's own record
is all there is. With the `cvelist` dataset installed, binwitness reads these records, as the CVE Program
publishes them in [cvelistV5](https://github.com/CVEProject/cvelistV5), for CVEs that OSV attributes to no
package.

A record reaches a component in one of four ways, given as the `basis` of the pair:

| `basis` | The record reaches the component |
|---|---|
| `cna_package` | by the package it names: `groupId:artifactId`, or a Maven repository URL whose path is the coordinates of a package OSV or the hash index knows. Other builds of the module are reached as for a record that names coordinates |
| `cna_cpe` | by a CPE it carries that is linked with the package, as above |
| `cna_learned` | by its product name, linked with the package the way a CPE is: by the [four conditions](#how-a-cpe-is-linked-with-a-package) above, from the CVEs OSV attributes and whose CNA records name one product |
| `advisory_direct` | with the `spring` dataset installed, Spring's advisory of the CVE names the module and gives the affected versions |

Product names are compared in words, so "The Eclipse Foundation / Eclipse Jetty" and "eclipse / jetty.project"
are the same product. When the package and product share only one CVE, the product name must also read as the
package: a word of the product name, other than words such as java, server or apache, is a word of the
artifactId.

### Which record and whose versions count

A CPE or a product name stands for a package only while NVD has not analysed the record, and not for a record
that names its packages.

A record NVD has analysed whose CPEs are not linked with the package is mostly about another product. Taking
the product name for it in October 2026 would have reached the ACS AEM Commons library with 1,023 records of
Adobe Experience Manager, and the Java driver with 19 of Oracle's "MySQL Connectors", which are about
Connector/Python.

The package and the advisory name a module on any record, unless NVD's CPEs for the record are linked with the
component; then NVD's versions decide.

A pair is given once, by the first way that reaches it: NVD's learned links, a module the NVD record or the
vendor's advisory names, then the four ways in the table's order.

`versions_from` says whose versions decided (`nvd`, `cna` or `advisory`), and `record_from` whether NVD has
the record with a CPE (`nvd`), only the CNA's is there (`cna`), or neither, so that the CVE is known from OSV's
advisory (`osv`). A candidate gives the CNA's short name and the dates of its record where there is one (`cna`,
`cna_published`, `cna_updated`).

### How versions are read

Versions are read in the terms of CVE JSON 5. When ranges overlap, `unaffected` takes priority, then
`affected`, then `unknown`. Outside every range, the default status applies. A default of `affected` is
inconclusive alongside affected ranges with an upper bound (including `<` or `<=`), since the vendor may never
have checked later versions. A default of `unknown` or a missing default is also inconclusive.

**A version the default calls unaffected is one the vendor did not list, not one it found safe**: a CNA
usually lists the release lines it supports, and older lines may have the flaw unremarked. A record that does
not tell is not given, and the summary counts the pair as left out. **Nor does a record count that calls no
version affected**: all that CVE-2023-22602 says is that Shiro is unaffected from 0 to 1.11.0, the release that
fixed it.

Git commit ranges are not read. A range typed `semver` whose versions are Maven's (Tomcat's `9.0.0.M1`) is
compared as Maven versions, and a range that starts at a product named in words ("Apache Ant 1.9.x" up to
1.9.15) starts at the release line the words give. A `lessThanOrEqual` end includes 1.9.15.

### One more flag

The flags of NVD's records apply as well, read from the CNA's description and the program files it names, and
one more:

- only on a line below those listed (`below_listed_lines`): the record gives affected ranges on two or more
  release lines, and the version is affected only by the range from the first version up, on a line older than
  the one that range ends on. The vendor listed the lines it supports and swept older ones in without looking:
  Spring's advisory of CVE-2026-47857 lists reactor-core up to 3.4.41 and lines 3.5 and 3.8, which flags
  3.3.13. A single range from the first version up is not flagged: that is the vendor saying every earlier
  version is affected.

### Pairs left out

Pairs reached by a CPE or a product name are also left out when the record's text names another module of the
project, as for NVD's records, or when the CNA's package name is an artifactId stem that leaves the build out
(Bouncy Castle writes `bcprov`, `bcpg`). The summary counts the pairs left out by reason and the pairs by
`basis` and by `versions_from`.
