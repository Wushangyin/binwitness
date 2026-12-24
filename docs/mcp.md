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
| `get_component` | one component by purl or by its full name: evidence, files, findings with fixed versions and advice, upgrade advice, what brings an npm package in; locations on request. A part of a name gets the names that contain it, never one of them as the answer | nothing |
| `get_vulnerability` | one finding with its OSV record: details, ranges, references, plus any recorded `reviews` | the advisory id to OSV, when the local datasets lack the record and lookups are allowed |
| `upgrade_plan` | steps, worst first: remove, upgrade, replace, or change the host of bundled components; each says what it clears, what remains, its caveats and, for an npm package, what brings it in. A release family is one step; its `per_member` lists the members with a target of their own or findings left | nothing |
| `list_candidates` | the scan's [NVD candidates](candidates.md), those with an unflagged component first, then worst first, filtered by text (component, CPE or the product a CNA's record names), severity, or without the disputed ones | nothing |
| `get_candidate` | one candidate: the NVD record as of the last sync, or the CNA's where NVD has given no CPE (status, description, CVSS, CWE, references, the CNA and its dates), the components it reaches with the version range and whose it is, each one's flags, how each CPE was learned, and what to check before taking it as a finding | nothing |
| `crosscheck` | classifies another scanner's export against a scan and saves the full report | what `crosscheck` sends; not offered with `--lookup local` |
| `get_chain` | the reachability chain for one finding and component, with class metadata and edge reasons (scrubbed at `masked`) | nothing |
| `get_class` | disassembled class outline (fields, annotations and method signatures, no method bodies); obeys `--code-access` | nothing |
| `get_method` | disassembled bytecode of one method (bounded, paginated by instruction offset); obeys `--code-access` | nothing |
| `list_resources` | application configuration files captured in the code store (`masked` and `full` only; non-well-known paths are masked at `masked`) | nothing |
| `read_resource` | read one configuration file from the code store (structure and allowlisted values at `masked`, raw at `full`) | nothing |
| `get_facts` | run fixed local predicates over the code store and return boolean verdicts with stable ids (`F1`, `F2`, …) — never raw keys or accepted prefixes | nothing |
| `record_review` | append a model-authored review (`call`, `input`, `config` or `other`; `yes`, `no` or `unsure`) with verified evidence to `<scan dir>/reviews.json` | nothing |
| `list_reviews` | list recorded reviews for a scan, filtered by finding, component, aspect or verdict | nothing |

## What every answer states

Every answer about a result starts with `coverage`: whether every lookup succeeded, what was not identified or
not checked, which lookups were off, the data sources and their dates, the binwitness version that scanned and
the one serving.

It also states what the result cannot say: a component without findings has no advisory in the data used as of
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
assistant gives a first judgment of one.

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
them.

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

Reviews (`record_review`, `list_reviews`) are appended atomically to `<scan dir>/reviews.json` (`format: 1`).
Every `yes` or `no` verdict must cite at least one evidence item (`{class, method[, descriptor, at]}`,
`{fact}` or `{resource, line}`) that exists in the scan and is permitted at the call's effective access level.

Reviews are stored locally with resolved real names (and scrubbed again when served by a `masked` server).
They never modify binwitness's reachability labels or finding counts; `list_reviews` and `get_vulnerability`
show them alongside the finding.

## Disclosure log

`<scan dir>/disclosures.jsonl` records one local JSONL line every time `get_chain`, `get_class`, `get_method`,
`list_resources`, `read_resource` or `get_facts` returns code, resources or facts: UTC `time`, `tool`,
effective `access` and `server_access`, the disclosed `items` in their real names (class, method, resource
path or fact ids), and `characters` returned. It is never sent anywhere.
