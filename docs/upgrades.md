# Upgrade advice

[README](../README.md) · **English** · [简体中文](zh-CN/upgrades.md)

For each vulnerable component, binwitness reads every advisory of its package and the list of versions
actually published, and works out which release leaves the findings behind. The result is the `upgrade` block
of the component in `binwitness.json`, the `upgrade` column of `components.csv` and the `binwitness:upgrade`
property in the SBOM; the summary's worst findings show it too.

| Verdict | Meaning |
|---|---|
| `upgrade` | a later release on the same major line is outside every advisory of the package |
| `upgrade-across-major` | only a later major line leaves out more advisories; compatibility is not assessed |
| `partial` | the best release on this line still falls inside some advisories, and no other line does better |
| `relocated` | the artifact moved to new coordinates (its POM says so), and a release there leaves out more advisories than any release of the old ones: `target_package` names them, `same_coordinates` keeps the advice for the old ones |
| `no-published-fix` | no published version of this coordinate leaves out more advisories (log4j 1.x): replace or remove it |
| `remove-malicious` | a malicious package: remove it; no version of it is an upgrade. If the package advisory lookup fails, the advice still stands with an `advisories-unread` caveat. The component counts toward `summary.incomplete.upgrade_advisories_not_read` and MCP reports `lookups_complete: false` |
| `unverified` | the version list or the advisories could not be read (one of them not a record, or listing the versions it affects in a form that cannot be read); the advisories' own fixed versions, where they were read, are listed, unchecked |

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

## Caveats

Caveats state what the advice does not know:

- a component bundled inside another artifact has to change with its host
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
