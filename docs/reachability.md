# Reachability

[README](../README.md) · **English** · [简体中文](zh-CN/reachability.md)

A finding says that the version delivered is affected. Whether the flaw can be exploited depends on four
things in turn:

1. the component is there;
2. its flawed code is called;
3. an attacker's input reaches that code;
4. privileges, configuration and the environment allow the flaw.

For Java, binwitness answers the second, at the granularity of classes, and annotates each finding with the
answer. The other three are not judged. No finding is removed, downgraded or left out of a count for its
annotation: it is evidence for the reviewer, not a filter.

## The three answers

Each pair of a finding and a component it affects gets one of three answers, in `reachability.finding`:

### `potential_path`

A chain of classes leads from the application's code to a class the fix changed or the advisory names. Each
step is confirmed by bytecode or inferred from a name or a framework's rule, and says which; `evidence` is
that of the weakest step, the entry point's included.

The chain is in `chain`, the entry point in `entry` (with `inferred_from` when only a file or a rule makes it
one), the application searched in `application`, the targets reached in `reached`. That list is cut off at a length;
`reached_total` counts all of them, and `reached_digest` tells whether they and their evidence are the same in two scans.

`same_name` says when the chain starts at the application's own class of the target's name, so that which copy
runs is not known; such an answer is `name_rule` at best.

### `no_path_found`

No chain was found within the analysis. **This does not mean the flaw cannot be exploited**: the analysis does
not see what is listed [below](#what-the-search-does-not-follow).

`searched` gives how many applications and entry classes the search started from and how many classes it
reached.

`if_created`, when there is one, gives the chain there would be if something outside the analysis (a framework
configured to, a deserializer) created a class no analysed code creates: its `target`, what would have to be
created (`assumes`: for each step through dispatch, in order, a list of classes one of which would have to be
created; one of each list, for every list), the `entry` it starts at (with `inferred_from`, as above), the
`application` and the `chain`.

`serializable_targets` lists the targets that are `Serializable` and of which, or of a subclass of which, an
instance can be made: an attacker's serialized stream could make one without any call path. It is a hint from
the class's type alone: whether the application deserializes a stream an attacker controls is not judged.

`fix_incomplete` says when some of the fix commits could not be read, so that classes only they changed are
not among the targets.

### `not_analysed`

No search was made, and `reason_code` says why:

- `not_java`: the component is not Java
- `no_application_code`: the application it is part of holds no application code
- `application_unreadable`: that application holds some, but none of its class files could be read
- `classes_unknown`: the component's classes were not read
- `no_target`: neither the fix nor the advisory names a class it holds. `no_target_because` says how that came:
  - `nothing_cited`: no fix commit or pull request of the project is cited
  - `not_read`: one is cited and could not be read, which an online scan or a sync of the `fixes` dataset may change
  - `not_in_component`: the classes that the fix changed are not in this component, but in another module of the project, for example
  - `no_main_class`: in the folders known to hold main code (`src/main/java` or its like, or `java` at the top of the repository),
    the fix changed no class that was there before: only tests, resources, new classes, code in another language, or classes in a
    folder of the project's own choice, such as the `src/java` of Apache Ivy
- `constants_only`: every class the fix or advisory names holds only compile-time constants, which the
  compiler copies into callers
- `target_shadowed`: the application's classes folder holds a class of the name of every target, which is
  loaded instead of the component's copy
- `turned_off`: the option was off. With `--no-reachability` every Java pair still gets this answer, so that
  its absence is never read as "not reachable"

### What an answer rests on

Every answer carries `judged`, which says what it rests on: whether the application's classes can call the
finding's classes, and not whether an attacker's input reaches them, nor privileges, configuration and the
environment. A `not_analysed` judged nothing at all.

A component in several applications (two wars) gets the strongest answer among them, and `applications` lists
those with a path, those without, and those not searched with the reason (`not_searched`; `target_shadowed`
when the application's own classes shadow every target it holds).

Targets the component holds whose copy an application's own class of the same name shadows are listed in
`shadowed_targets`; the brief says how many of the targets were searched. A `no_path_found` whose component
another application also holds, one not searched because its class files could not be read or its own classes
shadow the targets, says so in its brief.

## How the search works

The search reads every class file in the delivery with the standard library's parser; nothing is loaded or
run.

### Applications

Applications are searched each on its own: every war, every Spring Boot jar, and what is in neither. A war's
classes, in whatever folder of it, cannot call another war's.

A war also sees the jars of the delivery that are in no war or Spring Boot jar (an EAR's `lib/`, a server's
libraries shipped beside it), since its class loader's parent may hold them, but not class files outside any
jar; a Spring Boot jar sees only its own.

An application's class loader loads its classes folder (`WEB-INF/classes`, `BOOT-INF/classes`) before its
jars, so a jar's copy of a class the folder holds is left out; a shared jar's copy is kept, since the parent
may load it first.

When copies of a class remain that differ, which is loaded is not known: a step only some of them make is of
`name_rule` grade and says which copy makes it. The versions of a class a jar holds under `META-INF/versions/`
are copies too, since which one is loaded depends on the Java the application runs on. Service providers from
versioned `META-INF/services` files are included alongside those from the base files.

### Entry points

Entry points are the application's own classes, each with its kind (Spring request mapping, JAX-RS resource,
servlet, web service, RPC service, `main` method, application class):

- the classes outside any jar (`WEB-INF/classes`, `BOOT-INF/classes`)
- a packed application's classes folder (`BOOT-INF/classes`, `WEB-INF/classes`, excluding a Spring Boot loader
  at the root even if the manifest names it)
- non-packed jars that are no published library's (first-party, or outside any published jar and either
  unidentified or declaring coordinates no release repository has, including `SNAPSHOT` versions), less the
  libraries shaded into them. Offline, the `maven-hashes` dataset tells whether anybody published that version, of files
  called `.jar`; without it, or of another file (`.nar`), a jar that declares coordinates is taken for a library,
  and paths from it are missed: install it, or name your own with `--first-party-group`. What is merged into
  such a jar is the application's as well if that dataset lists no version of it and no vulnerability of it is
  known. A library that only another repository than Maven Central publishes (Confluent's, say) is taken for the
  application's own by all of this, online too unless `--maven-repo` names the repository, so paths can start in it. So is one that was
  [not asked about](network.md#maven-names-that-are-not-known-to-be-public) because no public list has its name or version

Others are entry points by inference, as a step inferred from a name is:

- the servlets, filters and listeners the application's `web.xml` declares
- a class another application file names (a bean in a Spring XML, a context class in `web.xml`)
- in a war, the servlets, filters and listeners a library's `web-fragment.xml` declares or its servlet
  annotations mark, and its `ServletContainerInitializer`s.

Resources and the manifest can name entry points even when the application's classes folder is empty. A class
named only in a comment is not counted.

### Targets

Targets are the classes the fix changed and the classes the advisory's text names (a nested class too, as
`Parser$Inner`). Both count: Log4Shell's fix changed `JndiManager`, its advisory names `JndiLookup`.

#### Which commits are read

The fix is read from the diffs of the GitHub commits and pull requests the finding's records cite, taken in
three tiers:

1. everything marked as the patch (by the local `fixes` dataset or by NVD's record in the local `nvd` dataset)
   or typed as the fix by an OSV record;
2. else every one cited;
3. else those that Apache Tomcat's security pages list for the CVE, by the local `fixes` dataset.

In whichever tier is taken, both its commits and its pull requests are read. Never taken: an advisory
database's own commits.

#### Commits taken for another project's

The `fixes` dataset takes a cited commit to be another project's (of a product bundling the component, say)
when its repository is not one the package's attributed records cite (any, when they cite none).

That is a guess, as those records may cite only some of the project's repositories: such a commit is not taken
on NVD's patch tag (`targets_from` names the tag left out, or `fix.note` when no commit or pull request
remains) or a citation, but is when an OSV record types it as the fix.

A commit the dataset set apart because nothing corroborated it as the project's (NVD had not tagged it and no
other record cited that repository) is taken once NVD tags it or an OSV record types it as the fix, but not on
a citation alone; a dataset synced before 1.3.0 does not say why it set a commit apart, so each is taken so
until `db sync fixes`.

#### Where the diffs come from

A commit the local `fixes` dataset has read is taken from it. The others, and one an earlier version read, are
read from the cache when this version fetched them before, else fetched.

One an earlier version read stays so until `db sync fixes` reads it again: `db status` counts them, and a scan
that could not fetch one (offline, say) tells how many it went without, and to sync.

A path git quotes (one holding a non-ASCII byte, say) is read as git wrote it; a diff of more than 16 MB, or
one whose file header cannot be read (a quoted name with an escape git does not write, a second path missing),
is not read, and says so.

#### What the result records

`targets_from` names the source, the tier and who marked it, and where the diffs were read, as `fix commits
(marked as the patch in the local fixes dataset; read from the local fixes dataset)`; targets of the last tier
say `cited, none marked as the fix`, so that the weaker ground shows.

`targets_total` counts the targets, `targets_searched` those an application with an entry point holds
unshadowed: fewer when some are shadowed (`shadowed_targets`) or held only where there is no entry point.

#### Classes that hold only constants

Classes holding only compile-time constants (at least one field, all `static final` with `ConstantValue`, only
`()V` `<init>`/`<clinit>` methods, superclass `java.lang.Object`, no interfaces, no class annotations, and no
reference to another non-JDK class) are excluded as targets and listed in `constants_only_targets`, because
`javac` copies their values into callers so no runtime reference to the class remains; if none remain, the
pair is `not_analysed` (`constants_only`).

### Steps

A step leads from one class to the next. By its evidence it is one of three kinds.

#### `bytecode`

The step is taken when the class calls a method of the next one, uses a field of it, creates it, extends or
implements it, or makes a lambda or method reference of a method of it (which runs when the function object
made is called).

#### `name_rule`

The step is taken when one of these holds:

- a name matches the [reflection rule](#names-assembled-from-constants) below
- a string constant or a class literal (`Foo.class`) of the class names the next one
- a `META-INF/services` file registers the next one as its implementation
- a resource the class reads by name lists it (when a single constant lists several names separated by commas,
  semicolons or whitespace, each is tried)
- the class loads a method handle of a method of it as a constant, with no call of the handle seen

Reading `META-INF/MANIFEST.MF` by name adds no step to the classes it lists. Reflection can create and call a
class so named.

A step only some of the differing copies of a class make, and a chain that starts at an entry point inferred
from a file or a framework's rule, are of this grade too.

#### `type_hierarchy`

The step is taken when the class calls an instance method through dispatch (`invokevirtual`,
`invokeinterface`) on a type, and the next class is a subtype of that type that declares a non-abstract
instance method of the name and descriptor called, of which, or of a subclass that inherits the method with no
class between declaring it again, an instance can be made, but that no code the search reached creates (class
hierarchy analysis).

Such a step never makes a potential path; it is used only for `if_created`, whose `assumes` names the classes
that would have to be created.

### Names assembled from constants

When a class calls `Class.forName` or `ClassLoader.loadClass`, the search also tries names assembled from
string constants in that copy of the class.

A prefix or suffix counts only if the same method loads it with `ldc` or `ldc_w` and concatenates strings
using `StringBuilder.append`, `StringBuffer.append`, `String.concat` or an `invokedynamic` backed by
`StringConcatFactory`.

A dotted prefix of at least three parts can end inside an identifier. A suffix starts with `.` or `$` and an
identifier follows. One nonempty run of identifier characters fits between them, as in
`org.apache.activemq.openwire.v` + `12` + `.MarshallerFactory`. With no suffix, only a prefix ending in a dot
and a simple class name without `$` count.

This broader rule skips `java.`, `javax.`, `jdk.`, `sun.` and `com.sun.` and skips a pattern matching more
than 32 classes. A complete class name stays an exact match. The inference excludes self references and does
not prove which strings the call receives.

### What is read of a class

Only what a class's code does counts: an instruction that calls, reads, creates or loads, and the bootstrap
methods of the `invokedynamic`s it runs; a reference that sits in the constant pool unused draws no step.

A class file that cannot be read is listed with the reason, never guessed at: one cut short, with an
instruction, an operand or a constant it should not have, annotations nested more than 32 deep, or larger than
16 MB. What is read is checked as it is read; this is not the JVM's verification, and what is not read is not
checked.

A class file that cannot be read changes nothing else in the scan: the same components, findings, counts and
warnings as with `--no-reachability`.

A `META-INF/services` file is decoded as `ServiceLoader` decodes it, in UTF-8 with a byte that is not UTF-8
replaced, so that a name holding one names no class; the other files are searched for class names in ASCII,
whatever their encoding. In a service file, and in the other files whose comments are lines (`.properties`,
`spring.factories`, YAML), a comment runs to the end of its line, which, as in Java, is a CR, an LF or both,
not another line separator; an XML comment runs to its `-->`.

### Which chain is shown

Of the targets reached, the chain shown leads to the one with the strongest evidence; among those, to a class
the advisory names before one the fix merely changed; then by the fewest steps inferred from names, then the
fewest steps.

A call through an interface needs no inference at the level of classes: the class that creates the
implementation refers to it, and the search reaches it there. Classes using reflection are counted in
`insufficient_evidence` because they may reach more classes than the name rules can infer.

## Example: Log4Shell

Log4Shell in a Spring web application shows why names are followed. log4j-api finds log4j-core at run time,
through a `META-INF/services` file and a class literal, and log4j-core's `Interpolator` loads `JndiLookup` by
its class name:

```
OrderController → LogManager → Provider → Log4jProvider → Log4jContextFactory → AbstractConfiguration
  → Interpolator → JndiLookup
```

The finding gets a potential path inferred from a name, where a search of direct references alone would report
no path.

## What the search does not follow

A "no path found" holds only within what the analysis sees. It does not follow:

- reflection with a name obtained wholly at run time or outside the constant prefix and suffix rules above
- dynamic proxies and bytecode generated at run time
- dependency injection by type, and annotations other than the entry points listed (an application's own
  classes are all entry points)
- classes loaded from outside the delivery (an application server's, plugins, the JDK's)
- callbacks from the JDK, unless the class called back is reached otherwise
- deserialization: a `Serializable` class can be instantiated from an attacker's stream without any call path
- configuration files that name classes other than by their full name (XML, YAML, properties)
- scripts, templates and expression languages that call Java code. An assistant can [search and read](mcp.md#scripts-and-pages)
  those in the code store
- native code

## In the results

`binwitness.json` states all of this once, in its top-level `reachability`: the statement, each application
with the classes read and reached, the entry classes by kind, the class files that could not be read with
their reasons, the files that may name classes (a `web.xml`, a service file) that could not be read
(`unreadable_resources`), and what is not covered.

A damaged entry leaves the others searchable. A jar that cannot be opened counts as one gap in
`unreadable_classes`, since the class count is unknown.

The summary's `reachable` line counts the answers, gives the share not analysed with its reasons (`no_target_because` in the JSON
summary counts those of `no_target`), how many
pairs rest on fix commits that could not be read (`fix_partly_unread` in the JSON summary), how many had
targets not searched (`targets_partly_searched`) and how many had an application holding the component not
searched (`applications_partly_searched`); a finding among the worst is tagged with the strongest answer over
the components it affects and, when it affects several, the evidence of each path (`[path: bytecode in 1, by
name in 1 of 2 components]`, `[no path found; some fix commits unread]`). Where a target or an application holding the component was
not searched, every output says so beside "no path found" (`[no path found; only partly searched]`): it is an answer about a part.

## Cost

Reading and searching a war of 24 jars and 10,224 classes adds about two and a half seconds to a scan; the fix
diffs are fetched once each, four at a time, and cached as the class names read from them.

After five failures GitHub is asked nothing more in that scan; what an earlier scan read is still used.
