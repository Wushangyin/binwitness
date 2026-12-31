# Upgrade advice

[README](../README.md) · **English** · [简体中文](zh-CN/upgrades.md)

For each vulnerable component, binwitness reads every advisory of its package and the list of versions
actually published, and works out which release leaves the findings behind. The result is the `upgrade` block
of the component in `binwitness.json`, the `upgrade` column of `components.csv` and the `binwitness:upgrade`
property in the SBOM; the summary's worst findings show it too. [`upgrades.csv`](#in-order-upgradescsv) puts all of it in the
order to take it.

| Verdict | Meaning |
|---|---|
| `upgrade` | a later release on the same major line is outside every advisory of the package |
| `upgrade-across-major` | only a later major line leaves out more advisories, or for a version below 1.0 of an npm or Python package a later `0.y`, which may change the API as well; compatibility is not assessed |
| `partial` | the best release on this line still falls inside some advisories, and no other line does better |
| `relocated` | the artifact moved to new coordinates (its POM says so), and a release there leaves out more advisories than any release of the old ones: `target_package` names them, `same_coordinates` keeps the advice for the old ones |
| `no-published-fix` | no published version of this coordinate leaves out more advisories (log4j 1.x): replace or remove it |
| `remove-malicious` | a malicious package: remove it; no version of it is an upgrade. If the package advisory lookup fails, the advice still stands with an `advisories-unread` caveat. The component counts toward `summary.incomplete.upgrade_advisories_not_read` and MCP reports `lookups_complete: false` |
| `unverified` | no upgrade could be verified: for one, the version list or the advisories could not be read (one of them not a record, or listing the versions it affects in a form that cannot be read); the advisories' own fixed versions, where they were read, are listed, unchecked |

## How the target is chosen

- The candidates are the published versions later than the one in use. Pre-releases are left out unless the
  version in use is one, and so are deprecated npm versions and withdrawn (yanked) Python ones. When only a
  pre-release would leave out more, a caveat names it.
- Each candidate is checked against all of the package's advisories, including those that do not affect the
  version in use, so the target is not a version that a later advisory covers. The winner has the fewest
  remaining findings, weighted by severity (one critical outweighs any number of highs; an unrated one counts
  as medium); among equals, the lowest version.
- A line is the first number of the version (`2.x`); calendar versions (`20231013`) form one line, and each
  npm or Python `0.y` is a line of its own. The verdict is `upgrade-across-major` only when a later line
  improves on both the version in use and the best candidate on its line, if any. A candidate on the current
  line is also given when it improves on the version in use.
- An advisory often says nothing of a major line that had ended when it was written: Tomcat's of 2025 name 9.0, 10.1 and
  11.0, and by its ranges 10.0.27, of 2022, is not affected. A version whose major line is passed over in this way, with
  releases before and after it named, counts as affected still; if it is the best there is all the same, a caveat
  (`line-not-named`) says so.
- An advisory often gives one build of a release as its bound: `12.8.2.jre11` as the fix, and nothing of `12.8.2.jre8`. The builds
  of a release for different Java versions have the same fixes, so the bound holds for each of them.
- A fixed version that an advisory names but that was never published (a branch that stopped receiving
  releases, or a fix filed under the package's old name after it moved) is listed in
  `fix_versions_not_published` and never proposed. Nor is a version that Maven's list of versions has and
  that holds nothing but previews (`mssql-jdbc` 12.7.0): the repository is asked for the POM of what is proposed.
- Variant builds keep their variant even after a move to new coordinates. Guava `-jre` stays on `-jre`, a
  driver built for `.jre11` on `.jre11`, and a library built for `-hadoop3` on `-hadoop3`. Where no such build has the fix, one of the same package for an older Java
  that has it is taken (`11.2.4.jre11` for `11.2.2.jre17`): a newer Java runs it, and not the reverse. That, like
  a target without the suffix, gets `flavor-dropped`. When the
  version in use has no variant and the best target is one (`1.2.83_noneautotype`), a caveat says so and names
  the alternatives. Variant builds that do equally well are all named (`33.7.2-android or 33.7.2-jre`).
- Maven artifacts of one group at one version (`spring-core`, `spring-web` and `spring-webmvc` 5.3.4) are
  released together and upgraded together, so they form a release family with one target: a version every
  member is published at, chosen by the advisories of all of them. Families are listed in `upgrade_families`,
  each member names its family in `upgrade_family`, and `per_member` shows what each member would need on its
  own. When some members stop being published, a caveat says so. A family for which the local hash index has no version
  on the same line that is clear of every advisory is looked up in the registry, every member of it.
- A member that is no longer published can hold the others back: Solr's artifacts have a common version only up to the last
  release of `solr-commons-csv`, 3.6.2. Where the others have a release that leaves less behind, they get it as their target,
  and the ended ones are listed in `left_behind`, as few as that takes. `with_all_members` keeps the target that all of them
  share. What is left behind has to be replaced or removed, or gets a target of its own if it has findings.
- Where an advisory has no fixed version for the package and names one for another (`dom4j:dom4j` was continued as
  `org.dom4j:dom4j`, and the last POM of the old one does not say so), `fixed_elsewhere` names it, with the finding and the
  version. It is a hint: whether the other package can take its place is not assessed.

## Caveats

Caveats state what the advice does not know:

- a component bundled inside a published artifact has to change with its host (`embedded-in-host`)
- a component merged into a file of which no published release is known (`merged-into-a-build`) is changed in the build of that
  file, if it is your own application; no release of anybody else has to be waited for
- a modified jar may carry local changes
- declared coordinates are unverified
- a component known only by a [version number left behind](scanning.md#version-numbers-left-behind) may not be there whole, or may have been changed (`known-by-a-trace`)
- a finding that came through another coordinate of the same file has its fixed versions listed separately
- a development dependency may not ship
- what requires an npm or Python package may not take the target (see [What brings a package
  in](output.md#what-brings-a-package-in))
- a target whose license is more restrictive than the version in use, or not one binwitness classifies, is
  named with both (`license-changes`: Elasticsearch 7.11 went from Apache-2.0 to Elastic-2.0 or SSPL-1.0).
  Both sides are read from the registry, only when licenses are looked up.

## In order: `upgrades.csv`

Every scan writes `upgrades.csv`, a row for each step, and the summary shows the first 20. It is the same plan that
`upgrade_plan` gives over [MCP](mcp.md#tools), worked out by the same code.

```
in order     11 steps (upgrades.csv has them in full)
              1. upgrade jquery 3.3.1 to 3.5.0; clears 3; medium, known exploited
              2. upgrade apache:jspwiki 2.11.1 to 2.12.4; clears 16; critical
              3. upgrade io.netty@4.1.77.Final (7 artifacts) in arthas-core.jar to 4.1.137.Final; clears 30; critical, 6 with a potential path
...
             10. upgrade bootstrap 4.2.1 to 5.0.0 (4.x to 5.x, 1 major version later); clears 1; medium
```

Below a step the summary has what else could be done, if there is something: the best version on the line in use, or the one that all
artifacts of the family share. It says for which artifacts, what that clears, what remains, and how severe the worst of it is. It is a
choice and no recommendation, and its compatibility is not assessed either:

```
              6. upgrade org.springframework.security@4.0.1.RELEASE (4 artifacts) to 7.0.7 (4.x to 7.x, 3 major versions later); clears 12, 1 remains; critical, 5 with a potential path
                 or on the same line: 4.2.16.RELEASE for these 4 artifacts: clears 4, 9 remain (CVE-2022-22978, CVE-2026-22732, CVE-2021-22112 and 6 more), the worst left is critical; compatibility not assessed
```

Malicious packages come first, then what has a finding in CISA's catalog of exploited vulnerabilities, then the rest by the worst
severity. One step is one thing to change:

- a component, or a release family with one target for all its members
- a published artifact with what is bundled inside it: `change the host`, with each part and where it would have to go in
  `what of it`. What is inside and could not be checked keeps its findings: they count as remaining. A newer host does not
  always have newer parts: scan the new one
- a member that its family [leaves behind](#how-the-target-is-chosen), right after the family. If it has no finding of its own, only the
  target of the family calls for the step: the summary and the report indent it, and the column `only if` says of which step
- a [product that you named](candidates.md#the-application-itself---product) with `--product`

| Column | Meaning |
|---|---|
| `step`, `action` | the place in the order; `remove`, `upgrade`, `replace or remove`, `change the host`, `ask the publisher` (a product for which NVD names nothing to go to), `not checked` |
| `what to change`, `what of it` | the component, the family, the host or the product; the members of the family with what each keeps and would need alone, or what is inside the host |
| `version in use`, `target version`, `new coordinates` | from where to where; the last one is filled in when the artifact moved |
| `release lines crossed` | `5.x to 7.x, 2 major versions later`; empty when the target is on the line in use |
| `worst severity`, `known exploited (CISA KEV)`, `findings with a potential path` | of the findings of what is changed. The last one is blank when no path was looked for, and 0 when none was found |
| `clears`, `remain`, `brings in` | how many findings the target leaves out, keeps, and has that the version in use has not |
| `findings cleared`, `findings that remain`, `why they remain`, `findings brought in` | their ids, and for each that remains whether no fix is named, the fix was not published or is not in the local hash index, the range could not be read, or a version with the fix is worse in all |
| `without leaving the release line` | the best version on the line in use, when the target is on another one and this one helps as well |
| `with the whole family` | the best version that all members share, when some are left behind |
| `fixed under other coordinates` | what the advisories name as fixed in another package |
| `merged into` | the files of no known published release that the component is part of |
| `brought in by` | for npm and Python, [what requires the package](output.md#what-brings-a-package-in) |
| `identified as`, `verdict`, `notes` | how sure the version in use is, the verdict of the table above, the caveats |
| `why not a lower fixed version` | for each lower version that an advisory names as fixed, [why it is not the target](#why-the-target-is-not-a-lower-version) |
| `only if` | `only if step 3 goes to 3.6.2`: nothing calls for this step but the target of that one. `only if step 3 goes to 2.0 or 1.3` where a smaller choice for that one calls for it as well |

What no advice could be worked out for is not left out: its rows come after the steps, with the action `not checked` and the
reason. When the scan did not check everything, or `--no-upgrades` was given, the last row has the action `INCOMPLETE` and says in
`notes` what is missing, so that an empty table is not taken for "nothing to do".

### Why the target is not a lower version

An advisory's `Fixed in` is about that advisory alone. Where the target is a later version than one of them,
`lower_fixed_versions` of the component or family lists each of the lower ones with the findings it is named for
(`named_for`) and everything that speaks against it (`why`: a `code`, with the `ids` of the findings or the `components` that it is about):

| Code | |
|---|---|
| `still-has` | the version has these of the component's or family's findings |
| `brings-in` | it has these, which the version in use has not |
| `line-not-named` | nothing says that its release line has the fix of these |
| `not-published` | the registry has no such version |
| `not-in-the-local-index` | the list of versions is the local hash index's, which does not have it. That does not tell whether it was published |
| `deprecated`, `withdrawn` | by who publishes it |
| `pre-release` | there are only pre-releases of it |
| `other-build` | it is not published in the build in use, such as `-jre` |
| `no-version-in-common` | the artifacts of the family have no version of that number in common |
| `not-known` | none of these holds, and the result does not say more |

The table and the report show the five nearest to the target with a few ids each, and so does `upgrade_plan` over MCP.
`worst_severity_left` says how severe the worst is of what the target, the version on the same line or the one for the whole family leaves,
and `unrated_left` how many of those have no severity: they may be worse.

### Products that you named

For a [product](candidates.md#the-application-itself---product) there are no advisories of a package and no list of releases. The
target is worked out from the ranges of NVD's records alone:

- Most ranges end before a version, which is then the one with the fix: `2.12.4`.
- Some end with the last affected version, and the fix is not named. The target is then `a version later than 8.0.45`; take the
  first release after it that there is.
- Where neither leaves a record out, the action is `ask the publisher`.
- A record can have a range that ends with a version and another that begins later on the same release line. It counts as
  remaining after the first one, since the next release may be in the second.
- A range that names releases before and after a line, and none on it, does not make that line a target without the flaw: the
  record counts as remaining there.
- Records that name the very version in use, and no range, may be about a build that has been patched since without a new number
  (as with vendors that deliver patch sets). `notes` says how many there are.

Whether such a version was published, for this edition of the product, is not checked, and `notes` says so.

## Where version lists come from

Version lists come from `maven-metadata.xml` on Maven Central (through `--maven-mirror` when given) and the
`--maven-repo` repositories, from the npm registry and from PyPI.

With the local hash index installed, `auto` uses the index when it contains every fixed version the advisories
name and, for each version in use, one on the same release line and for the same platform that none of the package's
advisories covers; otherwise it asks the repository. A pre-release such as `2.0.0-RC1` does not establish that `2.0.0`
was published. The advice gives the date of the index.

In `local` mode the lists come from the cache, or else from the index alone, so a missing fix gives the verdict
`unverified`. npm and Python advice needs the registry or a cached answer.

The builds of the 2000s that Maven Central keeps under the day they were made (`dom4j` 20040902.021138) are left out when
the artifact has numbered versions too: by number they come last, although they are the oldest.

## Artifacts that moved

Whether a Maven artifact left at `partial`, `no-published-fix` or `upgrade-across-major` moved to new
coordinates is read from the POM of its latest version, from the cache in an offline scan.
`relocation-unchecked` explains whether the move itself could not be established or the destination is known
but its version list or advisories could not be read. The comparison counts both remaining and new findings at
each target and uses the higher severity when the two coordinates disagree.
