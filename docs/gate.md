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
output name each finding that counts, its component, why it counts, and the option that counts it.

The status is 4 when

- a lookup failed, a file or a lock file could not be read, or nothing was found to check;
- packages were [not looked up because their names may not be public](network.md#packages-from-a-registry-of-your-own);
- `--fail-on-kev` is given and the KEV catalog was not available;
- a finding is gone and the new scan does not show why (`unconfirmed`), and it would have counted, or could have with
  `--fail-on-kev`, as the old scan had no KEV catalog;
- the new scan was told to leave out more than the old one: another `--exclude`, another first-party prefix, `--no-js`, or no
  `--class-search` any more.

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

If the old scan was not complete, a line says that what is new may have been there before.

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
| `counted` | each finding and component that counts, with the options that count it (`switches`) and why (`because`: a `code` and a text) |
| `cannot_tell` | what could not be told: a `code`, a text, and the `findings` if it is about single ones |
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
Of the released result `binwitness.json` is enough. As a GitHub Actions job, with the result of the last release and the accepted risks kept on the protected branch:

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
      # Build into source/dist here: versions are in jars and lock files.
      - run: binwitness scan source/dist -o new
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
