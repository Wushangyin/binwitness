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
| `start_scan` | scans files under a root in a separate `binwitness scan` process and returns a scan id at once; one scan at a time | what `scan` sends at the lookup level chosen |
| `scan_status` | running (elapsed time, last progress line), finished, failed (the end of the log), or `unreadable` with the `job.json` error | nothing |
| `open_result` | registers a `binwitness.json` made earlier and gives its overview | nothing |
| `list_scans` | scans in the results directory and results opened in this session. A damaged `job.json` marks only its own scan `unreadable` | nothing |
| `overview` | counts, the worst findings with advice, upgrade verdicts, license families and candidate counts by evidence and corroboration | nothing |
| `list_components` | one line per component, filtered by text, severity, ecosystem, license family or verdict; 20 per page, at most 100 | nothing |
| `list_unidentified` | unidentified jars with the reason, manifest `hint` (also in `declared`), `embedded_coordinates` and any `same_content_as` matches | nothing |
| `get_component` | one component by purl or by its full name: evidence, files, findings with fixed versions and advice, upgrade advice, what brings an npm or Python package in; locations on request. A part of a name gets the names that contain it, never one of them as the answer | nothing |
| `get_vulnerability` | one finding with its OSV record: details, ranges, references, plus any recorded `reviews` | the advisory id to OSV, when the local datasets lack the record and lookups are allowed |
| `upgrade_plan` | steps, worst first: remove, upgrade, replace, or change the host of bundled components; each says what it clears, what remains, its caveats and, for an npm or Python package, what brings it in. A release family is one step; its `per_member` lists the members with a target of their own or findings left | nothing |
| `list_candidates` | the scan's [NVD candidates](candidates.md), those with an unflagged component first, then worst first, filtered by text (component, CPE or the product a CNA's record names), severity, or without the disputed ones | nothing |
| `get_candidate` | one candidate: the NVD record as of the last sync, or the CNA's where NVD has given no CPE (status, description, CVSS, CWE, references, the CNA and its dates), the components it reaches with the version range and whose it is, each one's flags, how each CPE was learned, and what to check before taking it as a finding | nothing |
| `crosscheck` | classifies another scanner's export against a scan and saves the full report | what `crosscheck` sends; not offered with `--lookup local` |
| `get_chain` | the reachability chain for one finding and component, with class metadata and edge reasons (scrubbed at `masked`) | nothing |
| `get_class` | disassembled class outline (fields, annotations and method signatures, no method bodies). When several jars have the class, `other_copies` names them and `unit` picks one; obeys `--code-access` | nothing |
| `get_method` | disassembled bytecode of one method, a page at a time (`from_at` reads on at an instruction offset); obeys `--code-access` | nothing |
| `search_code` | [searches](#searching-the-code) the code and the configuration: calls of a method, references to a class, strings, class names, settings, file names; obeys `--code-access` | nothing |
| `list_resources` | application configuration files captured in the code store (`masked` and `full` only; non-well-known paths are masked at `masked`) | nothing |
| `read_resource` | read one configuration file from the code store, each line with its number in the file, long files a page at a time (structure and allowlisted values at `masked`, raw at `full`) | nothing |
| `get_facts` | run fixed local predicates over the code store and return boolean verdicts with stable ids (`F1`, `F2`, …) — never raw keys or accepted prefixes | nothing |
| `review_queue` | what the rules leave open and no review has judged yet, one entry per component: findings with a potential path, findings whose reachability is not analysed, candidates; filtered by kind, text or severity | nothing |
| `record_review` | append a model-authored [review](#reviews) of a finding or a candidate, or of several of one component at once (`call`, `input`, `configuration` or `applies`; `yes`, `no` or `unsure`), with verified evidence, to `<scan dir>/reviews.json` | the advisory id to OSV, when evidence quotes a record that the local datasets lack and lookups are allowed |
| `list_reviews` | list recorded reviews for a scan, filtered by finding, component, aspect or verdict | nothing |

## What every answer states

Every answer about a result starts with `coverage`: whether every lookup succeeded, what was not identified,
not covered or not checked, which lookups were off, the data sources and their dates, the binwitness version that scanned and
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
| `masked` | `library` plus application classes **on a reachability chain**, application configuration files and `get_facts`, with application names, first-party coordinates, unidentified jar names, folder names of the delivery, strings, large numbers and byte-array initialisers replaced by deterministic tokens |
| `full` | raw disassembly of every class and every configuration resource in the code store, plus raw fact locations |

The tokens of `masked` are `C<n>`, `m<n>`, `f<n>`, `P<n>`, `J<n>.ext`, `R<n>.ext`, `K<n>`, `<folder<n>>`, `<string:KIND>`,
`<number>` and `<bytes:N>`. Every existing tool's output is scrubbed with the same map.

What stays readable at `masked` is what others have published. A class name does if the Java platform or a published
library of the delivery has that class; a setting, tag, section or file name does if it is on binwitness's list of the
names that common frameworks and formats define. All else is taken for the application's own and masked. That can hit
the name of a less common library's setting too; `full` shows it. binwitness's own sentences and the texts of advisories
and CVE records are not masked. If a top-level package of yours has the name of a value that binwitness gives, such as
`file` or `bytecode`, that value is masked as well, and what its token stands for can be guessed from where it is.

Code inspection reads `<scan dir>/code/` created by `binwitness scan --keep-code` (enabled automatically by
`start_scan` when the server runs with `--code-access` other than `none`). It holds the application's classes and
configuration files, those in the folders `conf`, `config` and `etc` beside the program included, and the published
libraries whole, as far as they are 512 MiB of jars or less; what was left out is recorded, and a search says so. A
code store of an older version can still be opened. It has only the library classes that findings are about, so no
search in it is complete.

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
rather than risking an unmasked leak.

A client at `masked` that guesses a name learns nothing from the answer: a right guess is answered as a wrong one is.

## Searching the code

`search_code` answers what a chain cannot: whether something is there at all. It takes a `kind` and a `query`:

| Kind | Finds | Query |
|---|---|---|
| `call` | calls of a method, also those made through a class that extends the named one or that it extends or implements; `through` says which | `org.example.Foo.bar`, or one overload: `org.example.Foo.bar(I)V` |
| `type` | every reference to a class: created, extended, called, annotated with, named in a string or in a configuration file | `org.example.Foo` |
| `string` | string constants in code | a part of the text |
| `class` | classes by name, those of the libraries too | a part of the name |
| `config` | lines of the application's configuration files; `max-http-size` and `maxHttpSize` are one name | a part of the line |
| `file` | files by name | a part of the name |

Without a `unit` the application's own code and files are searched. `unit: "libraries"` searches all libraries, a jar's
file name, purl or `group:artifact` that one.

Every answer says how far it goes:

- `searched`: how many classes and files were read
- `not_searched`: what was not and why (too large, damaged, not in the code store, out of time after 60 seconds)
- `complete`: whether all of the scope was read. For `call`, what the classes extend must be known too: a method of
  the same name called on a class whose parents are not in the delivery is under `may_be_related`
- `cannot_see`: what no reading of the code shows, such as calls by reflection

`found: false` therefore means something only together with `complete: true`, and then only for that scope.

The classes that a multi-release jar has for newer versions of Java are searched as well. Their `unit` ends in the
folder they are in, such as `example-1.0.jar!/META-INF/versions/17`, and `get_class` and `get_method` take it. If a jar has two
files of one path that differ, the one that Java reads is searched, and the answer is not complete.

Below `full`, `call` and `type` take classes of the published libraries and of the Java platform, `config` searches the
text that `read_resource` shows, `file` takes the names that frameworks define (`web.xml`, `logback.xml`), `class` finds
published libraries' classes, and `string` is for libraries only. A hit in application code outside a finding's chain counts
as found, and `hits_not_shown` gives the jar it is in, without the place. At `library` only libraries are searched.

## Local facts

`get_facts` runs fixed predicates locally over the code store without sending secrets to the client:

- `shiro_cipher_key` checks whether a configured Shiro remember-me key matches any of 22 well-known public
  keys (reporting only `found` and `matches_public_key`, never the key bytes)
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

Every `yes` or `no` must cite evidence, and binwitness checks each item before it stores the review:

| Evidence | What is checked |
|---|---|
| `{class, method[, descriptor, at, unit]}`, `{fact}`, `{resource, line}` | it is in the scan's code store and permitted at the call's access level; a line that this level does not show cannot be cited. When jars hold differing copies of the class, `unit` has to name one |
| `{search: {kind, query[, unit]}, found}` | `search_code` is run again and has to give the same answer. `found: false` is accepted only where the search is complete. The review keeps the scope and how much was read |
| `{file, line, text}` | `text` is the whole of that line of a file of the scanned directory, spacing aside. `file` starts at that directory's name (`app/src/find.js`) or is a full path. Files under `node_modules` or `site-packages` can be cited too |
| `{absent[, in]}` | no file has the name as a whole word; one in a comment or a built file counts. Not searched: dependency folders, lock files, the dependency tables of `package.json`, files such as `pyproject.toml`, `setup.cfg` and `pom.xml` as a whole, binary files and files over 20 MB. The review keeps how many there were. `in` narrows the search to a directory |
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

A finding is there because its package and version match what the advisory lists as affected. The advisory's text may name a
narrower product or platform, such as the one the flaw was reported for. That can be a condition of the flaw or only an
example, and binwitness does not decide which: `get_vulnerability` says so beside the text, and a `no` to a finding that cites
nothing but the advisory's words or a flag is stored with a `caution`.

A result opened by its path does not say where the project lay. When a directory of that name lies deeper below
a `--root`, or there are several copies, give the full path of the one that was scanned.

The project's own files show little about a package that another one brings in. A `no` on `call` that rests only
on names missing from them is refused then, until the evidence shows how that other package uses it, or that it is
not used either. A Python package is looked for by the name it is imported by too (`beautifulsoup4` as `bs4`). One that cites the project's own code instead is stored with a `caution`. So is a `no` where the scan does
not know all that may bring the package in, knows others that do beside the project itself, or
where only a part of the project was searched. Read these first when going through what an assistant judged.

Reviews are appended atomically to `<scan dir>/reviews.json` (`format: 1`), locally and with real names. A server
with a lower access than the review was written at shows its verdict, but not the reason, nor the evidence that this
access does not read. Reviews never modify binwitness's reachability labels or finding
counts; `get_vulnerability` and `get_candidate` show them alongside. The text of a cited line is kept in that
file and not returned to the client.

`binwitness reviews out` sums them up, and with `-o DIR` writes `reviews.csv`: one row per review, beside what
the scan itself says of the finding, or `not in this result` when a later scan was written over the one that was
judged. Reviews are not deleted. To correct one, answer the same question again, with `unsure` if there is no evidence for
either: the later answer counts. The earlier ones stay, with `superseded_by` in the server's answers and without the
mark `latest` in the table.

## Disclosure log

`<scan dir>/disclosures.jsonl` records one local JSONL line every time `get_chain`, `get_class`, `get_method`,
`search_code`, `list_resources`, `read_resource` or `get_facts` returns code, resources or facts: UTC `time`, `tool`,
effective `access` and `server_access`, the disclosed `items` in their real names (class, method, resource
path, search query or fact ids), and `characters` returned. It is never sent anywhere.
