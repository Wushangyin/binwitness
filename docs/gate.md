# A gate for CI

[README](../README.md) · **English** · [简体中文](zh-CN/gate.md)

`binwitness scan` and `binwitness compare` can end with a status that fails a build. After `scan`, everything that was
found counts. After `compare`, only what the new delivery brought or made worse does, so that a project with old findings
can start with it.

| Option | Effect |
|---|---|
| `--fail-on high` | count findings at or above that severity (`critical`, `high`, `medium`, `low`) |
| `--fail-on-kev` | count findings that are known to be exploited (CISA KEV), whatever their severity; alone or with `--fail-on` |
| `--fail-on-ignore-dev` | do not count findings that only development dependencies have |
| `--accepted FILE` | do not count the [risks that were accepted](#accepted-risks) in that file |

## Exit status

| Status | Meaning |
|---|---|
| 0 | nothing counts, and all that could be identified was looked up |
| 2 | the command or the file of accepted risks is not right |
| 3 | something counts |
| 4 | nothing is known to count, but it could not be told for certain |

If something counts and something else could not be told, the status is 3, and both are said. The last lines on the error
output name each finding that counts, its component, why it counts, the option that counts it, and what to do about it:

```
binwitness: --fail-on: 36 findings fail the gate, listed once for each component that has them, 38 in all:
binwitness:   critical CVE-2015-3253 pkg:maven/org.codehaus.groovy/groovy-all@2.3.5: new (new component) [--fail-on critical]; what to do: upgrade org.codehaus.groovy:groovy-all 2.3.5 to 2.4.21, which clears it (step 12 of upgrades.csv of the new scan)
```

A finding has a line for each component that has it, and two versions of a package are two components. Where that makes more lines than
findings, the first line gives both numbers, here 36 findings on 38 lines; otherwise it is only `36 findings fail the gate:`.

The log has the first 20 lines and names the file that has all of them. Where a line would be longer than 300 characters and `gate.json` is written, it leaves out the reasons of what to do and ends with `in full in gate.json`. What to change and to which version is always there, so that a line with long names can still be longer. `gate.json` has them all, and so has, after `compare`, the last column of `comparison.csv`, `what to do`.

### What to do about a finding

It is taken from the [upgrade plan](upgrades.md#in-order-upgradescsv), and never the fixed version of the advisory by itself, which may not
be published or may bring in worse. Its `code` in `gate.json` is one of these:

| Code | |
|---|---|
| `cleared-by-the-upgrade` | the target of the step leaves the finding out |
| `stays-after-the-upgrade` | the step has a target and the finding is still there, with the reason: no fix is named, or a version with the fix is worse in all |
| `change-the-host` | the component is inside a published artifact, which is what to upgrade. What it then holds is known only from a scan of the new one |
| `no-version-to-upgrade-to` | no published version is better: replace or remove it |
| `remove-malicious` | remove it |
| `named-for-another-coordinate` | the finding is known only for other coordinates of the same file |
| `not-verified`, `not-looked-for` | the versions could not be checked, or `--no-upgrades` was given |

The status is 4 when

- a lookup failed, a file or a lock file could not be read, or nothing was found to check;
- packages were [not looked up because their names may not be public](network.md#packages-from-a-registry-of-your-own);
- `--fail-on-kev` is given and the KEV catalog was not available;
- a finding is gone and the new scan does not show why (`unconfirmed`), and it would have counted, or could have with
  `--fail-on-kev`, as the old scan had no KEV catalog;
- the new scan was told to leave out more than the old one: another `--exclude`, another first-party prefix, `--no-js`, or no
  `--class-search` any more.

Nothing to check means no jar and no component at all: a single one is enough for the status to be 0. So a 0 for a delivery of which
little was recognised does not say that it was checked. The line `nothing ... was found in what was identified; that leaves out ...`
says what was not, and so does `not_looked_at` in `gate.json`. Maven names that [were not sent because no public list has
them](network.md#maven-names-that-are-not-known-to-be-public) are among these: they do not make the status 4.

### What counts after `compare`

| Finding | Counts |
|---|---|
| `new`, or in a version that is there in addition to the old one | yes |
| `remaining`, more severe than in the old scan | yes, if it reaches the severity now |
| `remaining`, known to be exploited since the old scan | with `--fail-on-kev` |
| `remaining`, no longer only in a development dependency | with `--fail-on-ignore-dev`, which left it out before |
| `remaining`, its acceptance [does not hold](#accepted-risks) any more | yes |
| `remaining`, a malicious package | yes |
| `remaining` otherwise | no; a line says how many there are |
| `fixed` | no |
| `no-longer-reported` | no; a line says how many, since the delivery did not fix them |
| `unconfirmed` | status 4 |

If the old scan was not complete, a line says that what is new may have been there before. What each scan could not name (jars, packed
scripts, scripts of no known package, names without a version) is counted by kind, old and new, in the
[summary of `compare`](comparing.md#comparing-two-scans); more of it does not change the status.

### What does not count

- A finding whose advisories state no severity (`UNKNOWN`) counts only with `--fail-on low`. Otherwise a line names it.
- A finding below the severity that is known to be exploited is named in a line if `--fail-on-kev` is not given.
- A malicious package always counts, wherever it is: it runs when it is installed.
- [NVD candidates](candidates.md) and the records of a [product that you
  named](candidates.md#the-application-itself---product) never count. A line says how many there are, and `gate.json` lists them.
- What was found and could not be looked up for want of a name or a version is named and does not change the status; see
  [scanning](scanning.md#the-exit-status-of---fail-on).

## Accepted risks

A text file with one entry for each vulnerability in one version of a component. An empty line goes between two entries, and a
line that starts with `#` is a comment:

```
# Risks accepted for the web shop.

vulnerability: CVE-2020-36518
component: pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.4
accepted-by: Security team
reason: The service reads JSON only from our own back end.
until: 2027-03-31

vulnerability: CVE-2021-44228
component: pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
accepted-by: Security team
reason: Message lookups are turned off on every server; the upgrade is planned for February.
until: 2027-02-28
known-exploited: yes
```

| Field | |
|---|---|
| `vulnerability` | the id that the result shows. Another id of the same finding, such as its GHSA, does as well if it means one finding only |
| `component` | the purl with its exact version, as in `binwitness.json` and in the gate's own output. Ranges are not taken |
| `accepted-by`, `reason` | who accepted it, and why |
| `until` | the last day on which it holds, in UTC |
| `known-exploited` | `yes` if it is accepted although it is known to be exploited; may be left out |

A field that is missing, empty, unknown or not of its form ends the command with status 2 before the scan starts, and every
such line is named. So do two entries that accept the same finding in different terms.

An entry does not hold, and the finding counts again, when

- its last day is over;
- the component is at another version and is still affected;
- the vulnerability is known to be exploited and the entry does not say `known-exploited: yes`. If the KEV catalog was not
  available, that is not known, and the status is 4;
- its id means more than one finding of the component. Write an entry for each CVE.

Accepted findings stay in every result. The gate lists them with who accepted them and until when, `vulnerabilities.csv`
or `comparison.csv` has it in the column `accepted`, and entries that match nothing are named.

**Take this file from where the build itself comes from, not from what is scanned.** A delivery that brings its own list of
accepted risks would accept its own findings. In a pipeline that builds pull requests, take it from the protected branch.

## `gate.json`

Written beside the results: by `scan` always, by `compare` with `-o`. It is there only if a gate was asked for, and an older one is
removed when a new scan or comparison starts in the directory.

| Field | |
|---|---|
| `exit_status` | 0, 3 or 4 |
| `switches`, `day` | what was asked for, and the day that `until` was compared with |
| `counted` | each finding and component that counts, with the options that count it (`switches`), why (`because`: a `code` and a text) and [what to do](#what-to-do-about-a-finding) (`what_to_do`: for each component a `code`, the number of the `step`, the `target`, the `host` if it is inside one, and a text) |
| `cannot_tell` | what could not be told: a `code`, a text, the `findings` if it is about single ones, and for lookups that failed `listed_in`, the fields of `binwitness.json` that have what was not looked up |
| `gaps` | all that the result says nothing about, whether or not it has an effect on the status: the [`kind`](output.md#four-kinds-of-what-is-not-known) (`stops-a-gate`, `incomplete`, `not-known`, `out-of-scope`), a `name`, how many (`count`), a text with one example, and the `field` of `binwitness.json` that lists them |
| `not_counted` | `accepted`, `remaining`, `for_development`, `without_a_severity`, `known_exploited_without_the_switch`, `no_longer_reported`, `product_records`, `candidates` |
| `not_looked_at` | what the status says nothing about |
| `old_scan_not_whole` | what the old scan could not check |
| `acceptances` | every entry of the file: `holds`, `void` or `unused`, why, and the findings it means |

## Example

Scan each delivery, compare it with the last one that was released, and keep its result once it is released:

```
binwitness scan delivery/ -o new
binwitness compare released/ new/ -o comparison --fail-on high --fail-on-kev --accepted accepted-risks.txt
```

The first command has no gate, so that old findings do not fail the build; what it could not check makes the second one end with 4.
Of the released result `binwitness.json` is enough.

An advisory published after that scan is [`new`](comparing.md#comparing-two-scans) and fails the build, though the delivery may be the same.
To compare only the two deliveries, scan the released one again in the same job and compare with that result; this takes the released
files, not only their `binwitness.json`.

As a GitHub Actions job, with the result of the last release and the accepted risks kept on the protected branch:

```yaml
jobs:
  dependencies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {path: source}
      - uses: actions/checkout@v4
        with: {ref: main, path: trusted}
      - uses: actions/setup-python@v5
        with: {python-version: "3.13"}
      - run: pip install binwitness
      # What the services answered in earlier runs. A cache is never written over, hence a key of its own for each run.
      - uses: actions/cache/restore@v4
        with:
          path: ~/.cache/binwitness
          key: binwitness-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: binwitness-
      # Build into source/dist here: versions are in jars and lock files.
      - run: binwitness scan source/dist -o new
      # Kept here and not at the end: a job that the gate stops would keep nothing.
      - uses: actions/cache/save@v4
        if: always()
        with:
          path: ~/.cache/binwitness
          key: binwitness-${{ github.run_id }}-${{ github.run_attempt }}
      - run: >
          binwitness compare trusted/security/released new -o comparison
          --fail-on high --fail-on-kev --accepted trusted/security/accepted-risks.txt
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: dependencies
          path: |
            new
            comparison
```

The first run has no cache and takes minutes, nearly all of them spent waiting for the services; the runs after it ask only what is new
or [older than `--max-age`](scanning.md#options). Measured with 1.18.0 on 16 cores and a home connection, without local datasets:

| Delivery | | First run | Second run |
|---|---|---|---|
| `jspwiki-war-2.11.1.war` | 33 MB, 75 jars, 62 vulnerabilities | 141 s | 8 s |
| `jeesite.zip` (sources with their scripts) | 33 MB, 9 jars, 763 scripts, 37 vulnerabilities | 290 s | 2 s |
| `activiti-app-6.0.0.war` | 50 MB, 116 jars, 213 scripts, 215 vulnerabilities | 384 s | 17 s |

What counts is how many different jars, scripts and vulnerabilities there are, more than the size. If the job has a `timeout-minutes`,
set it by a first run of your own delivery, with room for a service that answers slowly: 20 minutes would have been
three times what the slowest of these took. A scan that is cut off writes no result, but what the services had answered by then is in the cache.
