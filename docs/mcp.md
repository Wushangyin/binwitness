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
| `get_class` | disassembled class outline (fields, annotations and method signatures, no method bodies); obeys `--code-access` | nothing |
| `get_method` | disassembled bytecode of one method (bounded, paginated by instruction offset); obeys `--code-access` | nothing |
| `list_resources` | application configuration files captured in the code store (`masked` and `full` only; non-well-known paths are masked at `masked`) | nothing |
| `read_resource` | read one configuration file from the code store (structure and allowlisted values at `masked`, raw at `full`) | nothing |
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
| `library` | disassembled classes of identified third-party libraries on Maven Central (public code only) plus library-level facts (`get_facts` omits application method names) |
| `masked` | `library` plus application classes **on a reachability chain**, application configuration files and `get_facts`, with application names, first-party coordinates, unidentified jar names, strings, large numbers and byte-array initialisers replaced by deterministic tokens |
| `full` | raw disassembly of every class and every configuration resource in the code store, plus raw fact locations |

The tokens of `masked` are `C<n>`, `m<n>`, `f<n>`, `P<n>`, `J<n>.ext`, `R<n>.ext`, `K<n>`, `<string:KIND>`,
`<number>` and `<bytes:N>`. Every existing tool's output is scrubbed with the same map.

Code inspection reads `<scan dir>/code/` created by `binwitness scan --keep-code` (enabled automatically by
`start_scan` when the server runs with `--code-access` other than `none`).

Code access treats a jar as public library code only when its bytes match a published artifact (`identical`,
`repackaged`, or `same-artifact`); a scan that could not check (`--offline`, `--lookup=local` without synced
datasets, or failed lookups) masks such jars at `masked` and refuses them at `library` rather than exposing
them. This includes the libraries merged into an application's own jar: they are told from its own modules by
names alone, so their names are masked too, unless a published jar in the delivery has the same class. A code
store that 1.10.0 or older wrote for such a jar counts as missing: scan again with `--keep-code`.

At `--code-access masked`, opening an older scan without a code store withholds chain and entry-class names
rather than risking an unmasked leak.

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

binwitness reports a finding whenever the version is affected, and does not drop one because its rules cannot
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
| `applies` | is the record about this component at this version at all? The question of a candidate |

Every `yes` or `no` must cite evidence, and binwitness checks each item before it stores the review:

| Evidence | What is checked |
|---|---|
| `{class, method[, descriptor, at]}`, `{fact}`, `{resource, line}` | it is in the scan's code store and permitted at the call's access level |
| `{file, line, text}` | `text` is the whole of that line of a file of the scanned directory, spacing aside. `file` starts at that directory's name (`app/src/find.js`) or is a full path. Files under `node_modules` or `site-packages` can be cited too |
| `{absent[, in]}` | no file has the name as a whole word; one in a comment or a built file counts. Not searched: dependency folders, lock files, the dependency tables of `package.json`, files such as `pyproject.toml`, `setup.cfg` and `pom.xml` as a whole, binary files and files over 20 MB. The review keeps how many there were. `in` narrows the search to a directory |
| `{record, text}` | the advisory or CVE record says so, word for word |
| `{flag}` | the scan gave the candidate this flag (or `corroborated`), or the component is for development alone (`dev_only`) |

`file` and `absent` need no `--keep-code` and work for npm and Python packages. They need the project to lie
under a `--root`, unpacked as it was scanned, and are refused on a `masked` server. binwitness answers only
whether the text or the name is there: the assistant reads the files with its own tools. It checks that what is
cited is so, not that it answers the question: a misspelled name is absent too. The reason and the evidence are
kept for a person to go through.

A result opened by its path does not say where the project lay. When a directory of that name lies deeper below
a `--root`, or there are several copies, give the full path of the one that was scanned.

The project's own files show little about a package that another one brings in. A `no` on `call` that rests only
on names missing from them is refused then, until the evidence shows how that other package uses it, or that it is
not used either. A Python package is looked for by the name it is imported by too (`beautifulsoup4` as `bs4`). One that cites the project's own code instead is stored with a `caution`. So is a `no` where the scan does
not know all that may bring the package in, knows others that do beside the project itself, or
where only a part of the project was searched. Read these first when going through what an assistant judged.

Reviews are appended atomically to `<scan dir>/reviews.json` (`format: 1`), locally and with real names (they
are scrubbed when a `masked` server shows them). They never modify binwitness's reachability labels or finding
counts; `get_vulnerability` and `get_candidate` show them alongside. The text of a cited line is kept in that
file and not returned to the client.

`binwitness reviews out` sums them up, and with `-o DIR` writes `reviews.csv`: one row per review, beside what
the scan itself says of the finding, or `not in this result` when a later scan was written over the one that was
judged. A question answered again keeps its earlier answers; `latest` marks the one that counts.

## Disclosure log

`<scan dir>/disclosures.jsonl` records one local JSONL line every time `get_chain`, `get_class`, `get_method`,
`list_resources`, `read_resource` or `get_facts` returns code, resources or facts: UTC `time`, `tool`,
effective `access` and `server_access`, the disclosed `items` in their real names (class, method, resource
path or fact ids), and `characters` returned. It is never sent anywhere.
