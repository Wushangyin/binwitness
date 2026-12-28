# MCP server

[README](../README.md) · **English** · [简体中文](zh-CN/mcp.md)

`binwitness mcp` lets an AI assistant run scans and read their results through the [Model Context
Protocol](https://modelcontextprotocol.io), over stdio. It needs the optional SDK (`pipx install
"binwitness[mcp]"`, or `pip install "binwitness[mcp]"`).

```
binwitness mcp --root ~/deliveries --lookup local
```

## Options

| Option | Purpose |
|---|---|
| `--root DIR` | a directory whose files the assistant may scan or cross-check (repeatable). Paths are resolved, symbolic links included, and must lie inside one. Without a root, only results opened by path can be read |
| `--lookup auto\|local\|online` | the most a scan may use; a tool call can ask for less, never more. With `local`, nothing leaves the machine and `crosscheck` is not offered. Default `auto` |
| `--allow-class-search` | let scans use `--class-search`, which sends class names (off by default) |
| `--code-access none\|library\|masked\|full` | how much bytecode, configuration and local-fact detail the MCP server may return to the client; a tool call may ask for less, never more. Default `none` (no bytecode or configuration leaves the server). Non-`none` servers pass `--keep-code` automatically on `start_scan` |
| `--results DIR` | where scans are written (default `~/.local/share/binwitness/scans`, on Windows `%LOCALAPPDATA%\binwitness\scans`) |
| `--cache-dir`, `--db-dir`, `--maven-mirror`, `--maven-repo`, `--workers`, `--max-age` | as for `scan` |

## Client setup

Claude Code:

```
claude mcp add binwitness -- binwitness mcp --root /home/me/deliveries --lookup local
```

Claude Desktop, Cursor and other clients configured with an `mcpServers` JSON file take the same command:

```json
{
  "mcpServers": {
    "binwitness": {
      "command": "binwitness",
      "args": ["mcp", "--root", "/home/me/deliveries", "--lookup", "local"]
    }
  }
}
```

## Tools

| Tool | What it does | Sends |
|---|---|---|
| `start_scan` | scans files under a root in a separate `binwitness scan` process and returns a scan id at once; one scan at a time. `products` names what the application is in NVD, as [`--product`](candidates.md#the-application-itself---product) does. `first_party_groups`, `first_party_npm`, `first_party_pypi`, `public_mirrors`, `public_npm` and `public_pypi` say what is your own, and which hosts and packages are public, as [the options of `scan`](scanning.md#options) do | what `scan` sends at the lookup level chosen |
| `scan_status` | running (elapsed time, last progress line), finished, failed (the end of the log), or `unreadable` with the `job.json` error | nothing |
| `open_result` | registers a `binwitness.json` made earlier and gives its overview | nothing |
| `list_scans` | scans in the results directory and results opened in this session. A damaged `job.json` marks only its own scan `unreadable` | nothing |
| `overview` | counts, the worst findings with advice, upgrade verdicts, license families, candidate counts by evidence and corroboration, the CVEs of [products that the user named](candidates.md#the-application-itself---product), and whether the application was looked up as one | nothing |
| `list_components` | one line per component, filtered by text, severity, ecosystem, license family or verdict; 20 per page, at most 100 | nothing |
| `list_unidentified` | unidentified jars with the reason, manifest `hint` (also in `declared`), `embedded_coordinates` and any `same_content_as` matches; `scripts_that_tell_of_themselves`: what scripts without a match say of themselves in their opening comment | nothing |
| `get_component` | one component by purl or by its full name: evidence, files, findings with fixed versions and advice, upgrade advice, what brings an npm or Python package in; locations on request. A part of a name gets the names that contain it, never one of them as the answer | nothing |
| `get_vulnerability` | one finding with its OSV record: details, ranges, references, plus any recorded `reviews`; or a CVE of a product that the user named, with NVD's record. At `full`, `scripts` says where a library found as a script file is and [which pages refer to it](#scripts-and-pages) | the advisory id to OSV, when the local datasets lack the record and lookups are allowed |
| `upgrade_plan` | the steps of [`upgrades.csv`](upgrades.md#in-order-upgradescsv), in the same order: remove, upgrade, replace, or change the host of bundled components, products that the user named included; each says what it clears, what remains and why, how many release lines it crosses, its caveats and, for an npm or Python package, what brings it in. A release family is one step; its `per_member` lists the members with a target of their own or findings left | nothing |
| `list_candidates` | the scan's [NVD candidates](candidates.md), those with an unflagged component first, then worst first, filtered by text (component, CPE or the product a CNA's record names), severity, or without the disputed ones; and the [advisories that nothing places](candidates.md#advisories-that-nothing-places) | nothing |
| `get_candidate` | one candidate: the NVD record as of the last sync, or the CNA's where NVD has given no CPE (status, description, CVSS, CWE, references, the CNA and its dates), the components it reaches with the version range and whose it is, each one's flags, how each CPE was learned, and what to check before taking it as a finding | nothing |
| `crosscheck` | classifies another scanner's export against a scan and saves the full report | what `crosscheck` sends; not offered with `--lookup local` |
| `get_chain` | the reachability chain for one finding and component, with class metadata and edge reasons (scrubbed at `masked`) | nothing |
| `get_class` | disassembled class outline (fields, annotations and method signatures, no method bodies). When several jars have the class, `other_copies` names them and `unit` picks one; obeys `--code-access` | nothing |
| `get_method` | disassembled bytecode of one method, a page at a time (`from_at` reads on at an instruction offset); obeys `--code-access` | nothing |
| `search_code` | [searches](#searching-the-code) the code and the configuration: calls of a method, references to a class, strings, class names, settings, file names, and at `full` texts in [scripts and pages](#scripts-and-pages); obeys `--code-access` | nothing |
| `list_resources` | application configuration files captured in the code store (`masked` and `full` only; non-well-known paths are masked at `masked`). With `kind: "script"` the scripts and pages, at `full` only | nothing |
| `read_resource` | read one configuration file from the code store, each line with its number in the file, long files a page at a time (structure and allowlisted values at `masked`, raw at `full`), or at `full` a script or page, from a `line` and a `character` on | nothing |
| `get_facts` | run fixed local predicates over the code store and return boolean verdicts with stable ids (`F1`, `F2`, …) — never raw keys or accepted prefixes | nothing |
| `review_queue` | what the rules leave open and no review has judged yet, one entry per component: findings with a potential path, findings whose reachability is not analysed, candidates; filtered by kind, text or severity. Once nothing is left it says how many `unsure` answers can be [looked at again](#a-second-look-at-an-unsure) | nothing |
| `record_review` | append a model-authored [review](#reviews) of a finding or a candidate, or of several of one component at once (`call`, `input`, `configuration` or `applies`; `yes`, `no` or `unsure`), with verified evidence, to `<scan dir>/reviews.json`; `unsure` can say what is missing; `recheck` answers an `unsure` a second time | the advisory id to OSV, when evidence quotes a record that the local datasets lack and lookups are allowed |
| `list_reviews` | list recorded reviews for a scan, filtered by finding, component, aspect, verdict, what is missing or the state of the evidence, or with `to_recheck` those to look at again; each says whether [what it cites is still the same](#after-a-later-scan) | nothing |

## What every answer states

Every answer about a result starts with `coverage`: whether every lookup succeeded, what was not identified,
not covered or not checked, which Maven names were [not asked about because no public list has them](network.md#maven-names-that-are-not-known-to-be-public)
(`not_asked`: how many, not which), which lookups were off, the data sources and their dates, the binwitness version that scanned and
the one serving.

`get_component`, `get_vulnerability` and `get_candidate`, which an assistant calls once per item, give it in brief:
whether every lookup succeeded, what failed, which were off when vulnerabilities were not looked up, whether the
reachability analysis was complete, and that `overview` has the rest. A component without findings still comes with the dates of the data, and an answer with a
`no_path_found` with what that search does not cover.

In full it also states what the result cannot say: a component without findings has no advisory in the data used as of
its date, which is not evidence that it has no flaws, and that a finding's reachability annotation answers
only whether application classes can call the affected classes, with what it rests on and leaves out
(`coverage.reachability`, whose `completeness` counts the pairs not analysed, those whose fix commits were
partly unread, those with targets or applications not searched, and the class files and other files that could
not be read): no path found is not evidence that a flaw cannot be exploited.

A worst finding that affects several components names the one its reachability answer is of
(`reachability_component`). The upgrade plan adds that compatibility with the application is not checked, that
a Maven dependency's version is often set by a BOM or parent POM, and that an npm package may be a dependency
of a dependency.

Where the target is later than a version that an advisory names as fixed, `lower_fixed_versions` says [why](upgrades.md#why-the-target-is-not-a-lower-version),
in a line for each of the five nearest to the target; `binwitness.json` has all of them.

Candidates are presented as leads for review, kept out of finding counts, with the points to check when an
assistant gives a first judgment of one: those that concern the fields this candidate has.

Lists are paged and file locations are counted, not listed, unless asked for, so that answers fit an
assistant's context.

## Code access

By default (`--code-access none`) the MCP server never returns bytecode, configuration files or local facts.
Raising `--code-access` lets an assistant follow a reachability chain into the disassembled bytecode and check
whether a finding's flawed method is actually called or configured:

| Level | What the client can read |
|---|---|
| `none` | default — metadata, findings, candidates and reachability summaries only; no code, resources or local facts |
| `library` | every class of the third-party libraries verified as published on Maven Central (public code only) plus library-level facts (`get_facts` omits application method names) |
| `masked` | `library` plus application classes **on a reachability chain**, application configuration files and `get_facts`, with application names, first-party coordinates, unidentified jar names, folder and file names of the delivery, strings, large numbers and byte-array initialisers replaced by deterministic tokens |
| `full` | raw disassembly of every class, every configuration resource and the scripts and pages in the code store, plus raw fact locations |

The tokens of `masked` are `C<n>`, `m<n>`, `f<n>`, `P<n>`, `J<n>.ext`, `R<n>.ext`, `K<n>`, `<folder<n>>`, `<file<n>>.ext`,
`<string:KIND>`, `<number>` and `<bytes:N>`. Every existing tool's output is scrubbed with the same map, and a token can be
used in the next question. `<name>` stands for a name that has no token of its own, in a warning for example, and
`<mirror<n>>` for the host of a package mirror.

What stays readable at `masked` is what others have published. A class name does if the Java platform or a published
library of the delivery has that class, and a package that only begins like one of the platform's (`javax.acme`) is not
one of them; a setting, tag, section or file name does if it is on binwitness's list of the
names that common frameworks and formats define. All else is taken for the application's own and masked. That can hit
the name of a less common library's setting too; `full` shows it. The parameters that a `web.xml` gives a servlet or filter
of a published library are readable where that library's own code has the name; their values are masked. If it is not certain
whose class the servlet or filter is, none of that file's parameter names are shown. binwitness's own sentences and the texts of advisories
and CVE records are not masked. If a top-level package of yours has the name of a value that binwitness gives, such as
`file` or `bytecode`, that value is masked as well, and what its token stands for can be guessed from where it is.

In a location, a warning or the coordinates that a jar asks for, too, a name is shown only if it is known to be public: the
folders that every delivery has (`WEB-INF`, `lib`, `node_modules`), the files that a framework or a package manager defines
(`web.xml`, `pom.xml`, `package-lock.json`), and jars, scripts and packages called after a published package that the scan
found. So a file outside any jar is called `<folder1>/<folder2>/package-lock.json` there. Unless a framework defines it, every line
of it is masked whole that is not made of public words alone, because the first word of a line in a start script can be a name
as well. Two things are shown all the same:

- The names of npm and Python packages that a project file, a lock file or an installed package states, unless it says as well
  that they are from [a host that is not known as public](network.md#packages-from-a-registry-of-your-own), or from an archive or a
  repository beside the project, and the names are not known to be public either. Name your own packages when scanning, with `--first-party-npm` and `--first-party-pypi`
  (`first_party_npm` and `first_party_pypi` of `start_scan`): then they are no components, and where one of them brings another
  package in, a token stands for it.
- What the client itself said, and in `list_scans` and `start_scan` the server's `--results` and `--root` directories, which it
  needs to start a scan. Do not name them after a client.

Code inspection reads `<scan dir>/code/` created by `binwitness scan --keep-code` (enabled automatically by
`start_scan` when the server runs with `--code-access` other than `none`). It holds the application's classes, all copies of
one that a jar has several of, its [settings](#settings) and the files that start it, wherever they lie in the delivery, the
published libraries whole, as far as they are 512 MiB of jars or less, and the [scripts and pages](#scripts-and-pages). A
configuration file is kept up to 8 MiB. What was left out is recorded, and a search says so.

A code store of an older version can still be opened. In one from before 1.17.0 a search of the settings that finds nothing is
not complete, because files outside the program's own folders and start scripts are not in it, nor is a search of the classes
that a jar has for newer versions of Java. No search is complete there if the scan left an archive unread, because the store
does not say so. One from before 1.16.0 has no scripts and pages, and one from
before 1.12.0 only the library classes that findings are about, so that no search in it is complete. Older versions of
binwitness do not open a code store that 1.17.0 wrote.

Code access treats a jar as public library code only when its bytes match a published artifact (`identical`,
`repackaged`, or `same-artifact`); a scan that could not check (`--offline`, `--lookup=local` without synced
datasets, or failed lookups) masks such jars at `masked` and refuses them at `library` rather than exposing
them. This includes the libraries merged into an application's own jar: they are told from its own modules by
names alone, so their names are masked too, unless a published jar in the delivery has the same class. A code
store that 1.10.0 or older wrote for such a jar counts as missing: scan again with `--keep-code`.

If your application's own modules are published on Maven Central as well, they are third-party libraries to a scan: there is
no code of your own then, no chain starts in it, and `masked` masks nothing of it. Name them when scanning, with
`--first-party-group` (`first_party_groups` of `start_scan`).

At `--code-access masked`, opening an older scan without a code store withholds chain and entry-class names
rather than risking an unmasked leak. Coordinates, jars, folders and files have tokens there as well, in reviews too.

A client at `masked` that guesses a name learns nothing from the answer: a right guess is answered as a wrong one is, also
where it stands beside a token (`C1.guess`).

## Searching the code

`search_code` answers what a chain cannot: whether something is there at all. It takes a `kind` and a `query`:

| Kind | Finds | Query |
|---|---|---|
| `call` | calls of a method, also those made through a class that extends the named one or that it extends or implements; `through` says which | `org.example.Foo.bar`, or one overload: `org.example.Foo.bar(java.lang.String, int)` or `org.example.Foo.bar(Ljava/lang/String;I)V`; a constructor: `org.example.Foo(int)` or `org.example.Foo.<init>` |
| `type` | every reference to a class: created, extended, called, annotated with, named in a string or in a configuration file | `org.example.Foo`, a nested class as `org.example.Foo$Bar` or `org.example.Foo.Bar` |
| `string` | string constants in code; for a class or a package use `type`, for the code does not hold those as strings | a part of the text |
| `class` | classes by name, those of the libraries too; below `full` only those of published libraries | a part of the name |
| `config` | lines of the application's [settings](#settings) and start scripts; `max-http-size` and `maxHttpSize` are one name | a part of the line |
| `file` | files by name | a part of the name |
| `script` | a text in the [scripts and pages](#scripts-and-pages), at `full` only | the text as it is written there |

A query that this kind cannot take is refused, so that it is not mistaken for one that found nothing: a class without its
package, a `*` inside a name, a text in quotes. If a method of a class that is not in the delivery, such as one of the Java
platform, is called with other parameters than the query has, the refusal lists those. Only a whole descriptor, with the
type returned, gets the answer that there is no such call. A name that is only written another way, as the path of a source
file (`src/main/java/org/example/Foo.java`), as an annotation (`@org.example.Foo`) or with a wrong capital letter, is read as the
class that it means or refused with the way it is written. `notes` says how a query was read.

Without a `unit` the application's own code and files are searched. `unit: "libraries"` searches all libraries, a jar's
file name, purl or `group:artifact` that one.

Every answer says how far it goes:

- `searched`: how many classes and files were read
- `not_searched`: what was not and why (too large, damaged, not in the code store, out of time after 60 seconds), how
  many, and the `names` of the first 20; below `full` only those of published libraries.
  An archive that was not opened or not read whole (an installer, a damaged zip, a `.7z` without an extractor) counts for
  every search but one of a single jar: what is asked for may be in it.
  Searches of kind `call`, `type` and `string` that name a `unit` are made one at a time, and waiting does not count
- `complete`: whether all of the scope was read. It is never so where nothing was read at all: that a jar with nothing but
  pages has no such string says nothing. For `call`, what the classes extend must be known too: a method of
  the same name called on a class whose parents are not in the delivery is under `may_be_related`
- `cannot_see`: what no reading of the code shows, such as calls by reflection

`found: false` therefore means something only together with `complete: true`, and then only for that scope.

The classes that a multi-release jar has for newer versions of Java are searched as well. Their `unit` ends in the
folder they are in, such as `example-1.0.jar!/META-INF/versions/17`, and `get_class` and `get_method` take it. A copy of a class
that Java does not load, because another one of the same name comes before it, is searched too. A hit in it says so under
`shadowed`, and does not show that the code runs. If a jar has two configuration files of one path that differ, the one that Java reads is
searched, and the answer is not complete.

The classes that start a Spring Boot jar (`org.springframework.boot.loader`) are searched with the libraries. Versions
before 1.15.0 did not keep them in the code store: for such a scan `notes` says so.

Below `full`, `call` and `type` take classes of the published libraries and of the Java platform, `config` searches the
text that `read_resource` shows, `file` takes the names that frameworks define (`web.xml`, `logback.xml`), `class` finds
published libraries' classes, and `string` is for libraries only. A search of kind `class` without a `unit` that finds
nothing is therefore not complete there: `not_searched` names the application's own classes, and `record_review` does not take
such an answer for proof that a class is absent. A hit in application code outside a finding's chain counts
as found, and `hits_not_shown` gives the jar it is in, without the place. At `library` only libraries are searched.

### Settings

A search of kind `config` reads these files of the application, and of the delivery outside any jar:

- those that end in `.xml`, `.properties`, `.yml`, `.yaml`, `.json`, `.conf`, `.cfg`, `.cnf`, `.config`, `.ini`, `.toml` or `.env`,
  names such as `.env.production`, and what Java and Spring read: `MANIFEST.MF`, the service declarations in
  `META-INF/services`, `.factories` and `.imports`
- what starts a program: `.sh`, `.bash`, `.bat`, `.cmd`, `.ps1`, `.service`, `.options`, `.vmoptions`, `.policy`, `Dockerfile`,
  `Procfile`, files without an extension that begin with `#!`, and the script in front of a jar that can be run by itself
- samples and older states of all these, such as `application.yml.example` and `log4j2.xml.bak`
- every file in `etc/default`, `etc/sysconfig` and `etc/conf.d`, whatever its name: what a service is started with is there

Those outside any jar may take 16 MiB together: a program's own come first, then the smallest, and last what an image has in
`/etc`. If there are more than 32 MiB of them, the choice is among the first 32 MiB that the scan comes to. One that has no room,
that is too large or that cannot be read is under `not_searched`, and so is an archive that could not be opened. A symbolic link
with such a name is read as the file that it leads to; if the delivery does not hold that file, the link is under `not_searched`.

Two things are no gap, and `notes` counts them when nothing is found: files of other kinds, those that may hold settings
first and then those that hold none as a rule (`.css`, `.md`), and the files of what is installed in the delivery, which are
the system's own in an image (but for `/etc`, which is read), those of a Java runtime and those of npm and Python packages.
A review that rests on such a search keeps both numbers.

`kind: "file"` finds every name in the delivery, those of files that are not kept as well. Only a hit with a `resource` can be
opened with `read_resource`. For one without, `read_resource` answers that the delivery has the file and that its contents were not
kept, with the reason where one is on record; at the lower levels it does so for the names that frameworks define alone. At `full` it
also takes a file by its place in the delivery, such as `shop.war!/WEB-INF/classes/app.yml`.

### Scripts and pages

Whether a flaw in a library such as jQuery matters is decided by the pages and scripts that call it. At `--code-access full`
an assistant can search and read them: files that end in `.js`, `.mjs`, `.cjs`, `.html`, `.htm`, `.xhtml`, `.jsp`, `.jspx`,
`.jspf`, `.tag`, `.tagx`, `.ftl`, `.ftlh`, `.vm` or `.vue`, wherever they lie in the delivery, with or without Java in it. At
the other levels nothing is told of them, not even whether there are any. The reachability analysis does not read them.

- `get_vulnerability` and `review_queue` give under `scripts` where the file of a vulnerable library is, and under
  `static_references` the pages that name it with `src=`. If none is found, that does not mean that it is not used: a tag
  library, a template or a loader can put it into a page.
- `search_code` with `kind: "script"` finds a text, not a pattern. Each hit has the `line` (from 1), the `character` in it
  (from 0), and up to 200 characters of that line before and after it, so that one in a file packed into a single line can be
  read. If nothing is written exactly so, what differs only in capital letters, spaces and quotes is found, and `notes` says so.
  Without a `unit` the application's own files are searched, with `"libraries"` those of recognised public ones. A file, a
  folder or an archive, named as the hits name it, can be a `unit` too.
- `read_resource` with `line` and `character` reads on from there.

A file is known by its whole place in the delivery: `shop.war!/js/a.js` and `shop.war!/WEB-INF/classes/js/a.js` are two. An end
of it that only one file has, such as `js/a.js`, is enough in a question. If a zip has two files of one path, the later one is
kept, as when it is unpacked.

One file is kept up to 8 MiB. Beside Java code all of them together may take a twentieth of the rest of the code store, or
8 MiB where that is more, and never more than the delivery itself; without Java it is 64 MiB. If that is not enough, the files
of vulnerable libraries are kept first, then the application's own, then what lies beside a vulnerable library, and the other
public libraries last. Installed npm packages without a known vulnerability that do not require one with it are not kept at all.
What is missing is under `not_searched`, and a search that may have missed something is not `complete`.

## Local facts

`get_facts` runs fixed predicates locally over the code store without sending secrets to the client:

- `shiro_cipher_key` checks whether a configured Shiro remember-me key matches any of 22 well-known public
  keys (reporting only `found` and `publicly_listed`, never the key bytes). Where no key was recognised, `note` says
  what the `shiro-core` of the delivery does without one, by its version: before 1.2.5 it uses the library's default
  key, which is public, and from 1.2.5 on it generates a random one at each start
- `log4j_lookups` checks `log4j2.formatMsgNoLookups` / `%m{nolookups}` in configuration (noting that JVM flags
  and environment variables are outside the archive)
- `jackson_default_typing` finds `ObjectMapper.enableDefaultTyping` / `activateDefaultTyping`
- `fastjson_autotype` finds `ParserConfig.setAutoTypeSupport` and counts `addAccept` calls without exposing
  accepted prefixes

## Reviews

binwitness reports a finding whenever package and version match an advisory, and does not drop one because its rules cannot
tell whether the flaw matters in this delivery. That judgement can be left to an assistant, which records it as
a review. `review_queue` lists what is open: what ships before development dependencies, known exploited and
severe first, candidates last. Each entry says by its `confidence` how the component is known, and of one severity those
known by a [version number left behind](scanning.md#version-numbers-left-behind) alone (`trace`) come after the others. What has a review leaves the list. A finding with no path found is listed only
when `kind` asks for it.

A review answers one question (`aspect`) with `yes`, `no` or `unsure`:

| Aspect | Question |
|---|---|
| `call` | is the flawed code called, in the way the advisory describes (with the arguments it names)? |
| `input` | does an attacker's input reach it? |
| `configuration` | does the configuration allow it? |
| `applies` | does the record cover this component at this version at all? The question of a candidate |

`call` is `no` when the callers of the flawed method were searched level by level, in the application and with
`unit: "libraries"`, every one of these searches was `complete`, and at the end there is neither a class of the application's
own nor one that its configuration names. A search does not see reflection: that goes into `assumes`, and is no reason to
answer `unsure`. It is not the end where the JDK passes the call on, through a service declaration (`META-INF/services`), an
SPI or deserialization.

Every `yes` or `no` must cite evidence, and binwitness checks each item before it stores the review:

| Evidence | What is checked |
|---|---|
| `{class, method[, descriptor, at, unit]}`, `{fact}`, `{resource, line}` | it is in the scan's code store and permitted at the call's access level; a line that this level does not show cannot be cited. When jars hold differing copies of the class, `unit` has to name one |
| `{resource, line, text}` | `text` is a part of that line of a [script or page](#scripts-and-pages) in the code store, exactly as it is written there: 16 to 1000 characters. If the file has it several times, a longer part is asked for, up to the whole line. At `full` only |
| `{search: {kind, query[, unit]}, found}` | `search_code` is run again and has to give the same answer. `found: false` is accepted only where the search is complete and has read something. The review keeps the scope, how much was read and, for `config`, how many files were not |
| `{file, line, text}` | `text` is the whole of that line of a file of the scanned directory, spacing aside, or an exact part of one longer than 1000 characters, and the file is [as it was scanned](#files-that-are-as-they-were-scanned). `file` starts at that directory's name (`app/src/find.js`) or is a full path. Files under `node_modules` or `site-packages` can be cited too |
| `{absent[, in]}` | no file has the name as a whole word; one in a comment or a built file counts. Not searched: dependency folders, lock files, the dependency tables of `package.json`, files such as `pyproject.toml`, `setup.cfg` and `pom.xml` as a whole, binary files and files over 20 MB. The review keeps how many there were. `in` narrows the search to a directory. All files there that the scan read have to be [as they were](#files-that-are-as-they-were-scanned) |
| `{record, text}` | the advisory or CVE record says so, word for word |
| `{flag}` | the scan gave the candidate this flag (or `corroborated`), or the component is for development alone (`dev_only`) |

`file` and `absent` need no `--keep-code` and work for npm and Python packages. They need the project to lie
under a `--root`, unpacked as it was scanned, and are refused on a `masked` server. binwitness answers only
whether the text or the name is there: the assistant reads the files with its own tools. It checks that what is
cited is so, not that it answers the question: a misspelled name is absent too. The reason and the evidence are
kept for a person to go through.

A search that finds nothing shows that a thing is not there, not that the flaw needs it. A `no` that rests on such
searches alone is refused: it takes the advisory's words (`{record, text}`) or another item with it. It is stored with a
`caution` that names what a search of that kind does not see. When several vulnerabilities are reviewed at once, this
holds for each of them, and nothing is stored if one lacks its evidence.

Where a component is known by a script file, a `no` on `call`, `input` or `configuration` needs at least one item that shows
what is there: a line of a script, a page or a configuration file, code, or a fact. The advisory, a text about the project such
as a README, a flag, a name that is absent and a search, whether it found something or not, are not enough, alone or together.

A finding is there because its package and version match what the advisory lists as affected. The advisory's text may name a
narrower product or platform, such as the one the flaw was reported for. That can be a condition of the flaw or only an
example, and binwitness does not decide which: `get_vulnerability` says so beside the text, and a `no` to a finding that cites
nothing but the advisory's words or a flag is stored with a `caution`.

The project's own files show little about a package that another one brings in. A `no` on `call` that rests only
on names missing from them is refused then, until the evidence shows how that other package uses it, or that it is
not used either. A Python package is looked for by the name it is imported by too (`beautifulsoup4` as `bs4`). One that cites the project's own code instead is stored with a `caution`. So is a `no` where the scan does
not know all that may bring the package in, knows others that do beside the project itself, or
where only a part of the project was searched. Read these first when going through what an assistant judged.

### Files that are as they were scanned

Two deliveries are often unpacked to directories of the same name, and what one of them holds is no evidence for the
scan of the other. A scan of a directory therefore keeps a digest of each of the project's own files, and of the
files of the npm and Python packages that it has findings or candidates for or that bring these in, in
`project-files.json` beside the result. `file` and `absent` are checked against it:

- A line is accepted when its file is the one that was scanned, wherever the directory lies now and whatever it is
  called. If the file was changed, is gone, or came after the scan, the evidence is refused. Where a link leads to
  the file, the review names the file.
- A name is absent when all files that the scan read there are the same and none has it. A file that came later does
  not stand in for one that is missing, and when the name is in it the evidence is refused too, the refusal saying
  that the scan did not read that file. In a dependency folder only packages with digests can be searched.
- Where a file or folder cannot be read, no name is absent, since it may be in there: narrow the search with `in`, or
  run the server as a user that may read it. Files over 20 MB and links that lead out of the project are only counted.
- Of several copies under the `--root` directories, all that are as they were scanned are searched, whatever the
  order of the roots. A full path means that place alone, and until the next scan the review is compared with that
  copy; give it when the directory lies deeper below a `--root` or has another name than at the scan. A path from
  the old name on, such as `app/src/find.js`, means a directory that is called so now, or a `--root` that is the
  scanned directory itself under its new name. The review names the files as the scan does.

After a refusal, name the directory that was scanned, or scan the one at hand.

Where there are no digests to compare with, the evidence is stored with `unconfirmed: true` and a `caution`: a line
of a package without digests, if the project's own files all lie under a `--root` and are as they were scanned; and any line
or name if the result was written by binwitness 1.13.0 or older, or its `project-files.json` is lost or damaged. It may then be of another
directory of the same name. The mark is shown at every access level, and is a column of `reviews.csv`.

### What an `unsure` lacks

An `unsure` can say what would settle it, so that a question for whoever runs the system is told from one that was too hard:

- `missing`: `deployment` (how it is run or set up there), `unreadable` (code or files that could not be read), `advisory` (it does not
  say what the flaw needs), or `other`, which the reason then names. Only an `unsure` can have it.
- `assumes`: in a sentence, the condition of the deployment that the answer hangs on, such as "the management port is reachable
  from outside". A `yes` or `no` can have it too.

Neither is required. An `unsure` without both is stored, with a hint in the answer. Both are columns of `reviews.csv`, and
`list_reviews` can be filtered by `missing`.

### A second look at an `unsure`

Some answers are `unsure` because something was overlooked. When nothing is left in the queue, `review_queue` says under
`unsure_to_look_at_again` how many there are and what each lacks. `list_reviews` with `to_recheck` gives them: the latest answer
to each question, without those that lack the `deployment`, that were looked at again before, or whose evidence has
[changed](#after-a-later-scan), which are in the queue itself. `record_review` with `recheck` answers one, and the review then names
the earlier one in `recheck_of`.

- Do it in another session, a dozen at a time. A session that gave an answer tends to give it again.
- The reason given before is a lead, not evidence. Read the advisory and the code anew.
- For a `yes` or a `no` the reason says which evidence is new, or what was overlooked before.
- Without new grounds `unsure` stays the right answer. What is only guessed of the deployment stays `unsure`.

### After a later scan

A review keeps digests of what it cites. When a later scan was written into the same directory, or the project's
files were changed, `evidence_now` says what has become of that:

| `evidence_now` | Meaning |
|---|---|
| `unchanged` | the component's files, what the scan says of the finding, and all that is cited are the same |
| `changed` | at least one of them is not, or the scan no longer finds the vulnerability for the component; `evidence_now_because` says which |
| `not_checkable` | nothing is known to have changed, but something could not be compared; `evidence_now_because` says why |
| `not_compared_yet` | the time for one call was over; ask again and it goes on from there |

A method is compared with its bytecode, its exception handlers, its annotations and the lambdas in it, not with line numbers.
A cited line may move in its file, but not to another key, block or element. Where binwitness does not know a format well enough
to tell that, such as shell scripts, templates, HOCON, SQL, Dockerfiles, PHP or C, a line counts as the same only in a file that
did not change at all, as `changed` if it is gone, and as `not_checkable` otherwise. Text quoted from a script or a page is looked for in the same
file: `unchanged` if it is there, in whatever line, and `changed` if not. A search is made again, and so is one for a name that was absent.
Lines and names of project files are looked up again each time, scan or no scan, as is the text of the advisory. Nothing is
fetched for it: an advisory that is not in the local datasets or the cache is `not_checkable`. So are a review that 1.12.0 or
older recorded, one that cites nothing, and one that cites code when the scan that is there now has no code store.

The project's files are compared only where they are those that the scan that is there now has read. Without a
`--root` that holds them, or where another copy is found, the review is `not_checkable`, and `evidence_now_because`
says which it is. A review with `unconfirmed` evidence is never `unchanged`: it is `changed` where a difference is
found and `not_checkable` otherwise.

`unchanged` is no confirmation. It says that the cited things are the same, not that the conclusion holds: a new caller of a
cited method, for one, is not noticed. If a `no` rests on nobody calling a method, cite the search that found no call
(`found: false`). It is made again, and a new call shows.

`review_queue` lists a finding again when the evidence of its latest answer has `changed`, with the questions to answer again
in `evidence_changed_for`. These come first in their component's entry, and are all named however many there are.
A finding that is `no_path_found` in the new scan is listed too, which the queue leaves out otherwise. How many answers
are in which state is in `reviews_of_an_earlier_scan`. An answer that is `not_checkable`, not compared yet,
`unconfirmed` or without evidence counts as given and does not come back; `not_confirmed` counts these, and `of_these_not_confirmed`
does by kind. `list_reviews` with `evidence_now` lists the latest answers in one state.

A scan started over MCP always gets a directory of its own, so this is for results that `binwitness scan` writes to the same
`-o` directory again.

### Where reviews are kept

Reviews are appended atomically to `<scan dir>/reviews.json` (`format: 2`), locally and with real names. A server
with a lower access than the review was written at shows its verdict, but not the reason, nor the evidence that this
access does not read. Reviews never modify binwitness's reachability labels or finding
counts; `get_vulnerability` and `get_candidate` show them alongside. The text of a cited line of a project file and the digests are kept in that
file and not returned to the client; what was quoted of a script or page, and its place, are returned at `full` only. A file of `format: 1` is read as before and becomes `format: 2` with the next review;
binwitness 1.12.0 and older refuse it then.

A `masked` server shows the reason, `assumes` and `caution` of a review only if it was written at `masked`, since their text may
hold names that this scan does not know. For the same reason the names in a review of an earlier scan are replaced by
`<withheld: …>` where this scan does not have them.

The path of a cited project file is shown at every level but `masked`.

A review is refused, and nothing is stored, if a scan writes to the directory or a cited file is changed while it is being
recorded. Ask again then.

`binwitness reviews out` sums them up, and with `-o DIR` writes `reviews.csv`: one row per review, beside what
the scan itself says of the finding, or `not in this result` when a later scan was written over the one that was
judged. The columns `evidence now` and `evidence now because` say the same as `evidence_now`, and
`cites unconfirmed files` has `yes` where evidence is marked `unconfirmed`. For reviews that cite the project's
own files, `--root DIR` names a directory that holds the project; `--cache-dir` and `--db-dir` say where the advisories
are when they are not in the usual place. Reviews are not deleted. To correct one, answer the same question again, with `unsure` if there is no evidence for
either: the later answer counts. The earlier ones stay, with `superseded_by` in the server's answers and without the
mark `latest` in the table.

The table is a working paper for the person who signs off, and holds every answer that was given. To go through it:

1. Filter `latest` for `yes`. The other rows are answers that a later one replaced.
2. Look at `evidence now`. Rows with `changed` have to be judged again. For `not_checkable` and for `yes` in
   `cites unconfirmed files`, check by hand that the evidence is of this delivery.
3. Of the rest, check the rows with the verdict `no` and a `caution` first: they rule a finding out, and the caution
   says what the evidence does not show.

## Disclosure log

`<scan dir>/disclosures.jsonl` records one local JSONL line every time `get_chain`, `get_class`, `get_method`,
`search_code`, `list_resources`, `read_resource` or `get_facts` returns code, resources or facts: UTC `time`, `tool`,
effective `access` and `server_access`, the disclosed `items` in their real names (class, method, resource
path, search query or fact ids), and `characters` returned. It is never sent anywhere.
