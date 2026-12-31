# 升级建议

[README](../../README.zh-CN.md) · [English](../upgrades.md) · **简体中文**

对每个有漏洞的组件，binwitness 读取该包的全部公告和实际发布过的版本列表，算出哪个版本能离开这些发现。结果写在 `binwitness.json` 中该组件的 `upgrade` 块里，也是 `components.csv` 的 `upgrade` 列和 SBOM 中的 `binwitness:upgrade` 属性；摘要里的最严重发现同样带上它。[`upgrades.csv`](#按顺序列出upgradescsv) 把全部建议排成先后顺序。

| 结论 | 含义 |
|---|---|
| `upgrade` | 同一主版本线上有更晚的版本不在该包任何公告的影响范围内 |
| `upgrade-across-major` | 只有更晚的主版本线能离开更多公告；npm 和 Python 包低于 1.0 的版本，指更晚的 `0.y`，它同样可能改动接口；不评估兼容性 |
| `partial` | 这条线上最好的版本仍在部分公告范围内，其他版本线也不比它好 |
| `relocated` | 构件已迁到新坐标（其 POM 写明），新坐标下有版本比旧坐标的任何版本都能离开更多公告：`target_package` 给出新坐标，`same_coordinates` 保留针对旧坐标的建议 |
| `no-published-fix` | 这个坐标没有任何已发布版本能离开更多公告（log4j 1.x）：替换或移除 |
| `remove-malicious` | 恶意包：移除，它的任何版本都不算升级。查询该包的公告失败时仍建议移除，附上 `advisories-unread` 提示。该组件计入 `summary.incomplete.upgrade_advisories_not_read`，MCP 返回 `lookups_complete: false` |
| `unverified` | 没有能够核实的升级版本：例如读不到版本列表或公告（有一条不是记录，或受影响版本写成读不了的形式）；读到了的话，列出公告自己写的修复版本，未经核实 |

## 目标版本的选法

- 候选是比当前版本更晚的已发布版本。除非当前用的就是预发布版，否则不考虑预发布版，也不考虑已弃用的 npm 版本和已撤回（yanked）的 Python 版本。只有某个预发布版能离开更多公告时，会在注意事项中点名。
- 每个候选都拿该包的全部公告来核对，包括不影响当前版本的那些，所以不会建议一个被更晚公告覆盖的版本。按严重度加权，剩余发现最少者胜出（一条严重压过任意条高危；没有评级的按中危计）；相同时取最低版本。
- 版本线按版本号的第一个数字划分（`2.x`）；日历式版本（`20231013`）算一条线，npm 和 Python 的每个 `0.y` 各算一条线。只有更晚的版本线既优于在用版本、又优于当前线上最好的候选（如有），才给出 `upgrade-across-major`。当前线上最好的候选也优于在用版本时，会一并列出。
- 公告往往不提写公告时已停止维护的主版本线：Tomcat 2025 年的公告只写了 9.0、10.1 和 11.0，照范围看，2022 年的 10.0.27 不受影响。像这样前后的版本都被点名、唯独自己所在的主版本线没被提到的版本，仍按受影响计；即便如此它还是最好的选择时，注意事项会说明（`line-not-named`）。
- 公告的边界往往只写同一次发布里的一个构建：修复版本写了 `12.8.2.jre11`，没提 `12.8.2.jre8`。同一次发布给不同 Java 版本的构建，修复是一样的，所以这个边界对每个构建都算数。
- 公告写了、但从未发布的修复版本（某个分支已停止发版，或包改名后修复登记在旧名下）列入 `fix_versions_not_published`，从不作为建议。Maven 的版本清单里有、实际只发过预览版的版本（`mssql-jdbc` 12.7.0）也不作为建议：给出建议前会向仓库核对它的 POM 是否存在。
- 变体构建在迁移坐标后也保留原变体。Guava 的 `-jre` 构建沿用 `-jre`，驱动的 `.jre11` 构建沿用 `.jre11`，给 Hadoop 3 的 `-hadoop3` 构建沿用 `-hadoop3`。同一种构建都没有修复时，改用同一个包给更旧 Java 的、已修复的构建（`11.2.2.jre17` 升到 `11.2.4.jre11`）：新的 Java 能运行它，反过来不行。这种情况和目标版本不再带变体后缀时一样，标记 `flavor-dropped`。当前版本没有变体、而最佳目标带变体（`1.2.83_noneautotype`）时，注意事项会说明并列出其他选择。几个变体效果相同时全部列出（`33.7.2-android or 33.7.2-jre`）。
- 同一 group、同一版本的 Maven 构件（`spring-core`、`spring-web`、`spring-webmvc` 5.3.4）是一起发布、一起升级的，因此算作一个发布族，只给一个目标：所有成员都发布过的某个版本，按全体成员的公告来选。发布族列在 `upgrade_families` 中，每个成员在 `upgrade_family` 中写明所属的族，`per_member` 给出各成员单独升级时需要的版本。有成员停止发布时，注意事项会说明。本地哈希索引里找不到同一版本线上不受任何公告影响的版本时，全体成员都改查仓库。
- 已停止发布的成员可能拖住其他成员：Solr 各构件共有的版本只到 `solr-commons-csv` 的最后一版 3.6.2。其他成员另有版本剩下的发现更少时，就以那个版本为目标，停止发布的列入 `left_behind`，只列确实到不了该版本的。`with_all_members` 保留全体成员共有的目标。没有随之更新的成员需要替换或移除；它自己有发现时，会有自己的目标。
- 公告没有给这个包写修复版本、却给另一个包写了时（`dom4j:dom4j` 后来以 `org.dom4j:dom4j` 继续发布，旧坐标的最后一份 POM 并没有说明），`fixed_elsewhere` 写明是哪个包、哪条发现、哪个版本。这只是线索，不评估另一个包能否替代它。

## 注意事项

注意事项写明建议本身不知道的情况：

- 打包在已发布构件里的组件要随宿主构件一起换（`embedded-in-host`）
- 合并进某个文件、而这个文件查不到已发布版本的组件（`merged-into-a-build`）：如果该文件是你们自己的应用，改它的构建即可，不必等别人发版
- 被修改过的 jar 可能带有本地改动
- 声明出来的坐标未经核实
- 凭[残留的版本号](scanning.md#残留的版本号)认出的组件，代码可能不完整，也可能被改过（`known-by-a-trace`）
- 经同一文件的另一个坐标查到的发现，其修复版本单独列出
- 开发依赖可能并不随产品交付
- 要求某个 npm 包或 Python 包的一方可能不接受目标版本（见[包由谁带入](output.md#包由谁带入)）
- 目标版本的许可证比当前版本更严、或是 binwitness 不认识的许可证时，两边的许可证都会写明（`license-changes`，例如 Elasticsearch 7.11 从 Apache-2.0 改成了 Elastic-2.0 或 SSPL-1.0）。两边都以包仓库登记的为准，查许可证时才核对。

## 按顺序列出：`upgrades.csv`

每次扫描都会写出 `upgrades.csv`，一步一行；摘要显示前 20 步。它与 [MCP](mcp.md#工具) 的 `upgrade_plan` 是同一份计划，由同一段代码算出。

```
in order     11 steps (upgrades.csv has them in full)
              1. upgrade jquery 3.3.1 to 3.5.0; clears 3; medium, known exploited
              2. upgrade apache:jspwiki 2.11.1 to 2.12.4; clears 16; critical
              3. upgrade io.netty@4.1.77.Final (7 artifacts) in arthas-core.jar to 4.1.137.Final; clears 30; critical, 6 with a potential path
...
             10. upgrade bootstrap 4.2.1 to 5.0.0 (4.x to 5.x, 1 major version later); clears 1; medium
```

某一步还有别的做法时，摘要写在这一步下面：当前版本线上最好的版本，或全族共有的版本，写明适用于哪些构件、能消除几条、还剩哪些、剩下的最高是什么等级。这只是列出选择，不是推荐，兼容性同样没有评估：

```
              6. upgrade org.springframework.security@4.0.1.RELEASE (4 artifacts) to 7.0.7 (4.x to 7.x, 3 major versions later); clears 12, 1 remains; critical, 5 with a potential path
                 or on the same line: 4.2.16.RELEASE for these 4 artifacts: clears 4, 9 remain (CVE-2022-22978, CVE-2026-22732, CVE-2021-22112 and 6 more), the worst left is critical; compatibility not assessed
```

恶意包排在最前，其次是有发现列入 CISA 已知被利用目录的，其余按最高严重度排列。一步对应一处改动：

- 一个组件，或一个发布族（全体成员一个目标）
- 一个已发布的构件连同打包在里面的组件：`change the host`，里面每个组件各自要到什么版本写在 `what of it`；里面没能查成的组件，它的发现仍算剩余。宿主构件升级后，里面的组件不一定跟着更新，要拿新的宿主构件重新扫描
- [没有随发布族更新](#目标版本的选法)的成员，紧跟在该发布族之后。它自己没有发现时，只是因为该发布族的目标才需要处理：摘要和报告把它缩进，`only if` 一列写明是因为哪一步
- 用 `--product` [指定的产品](candidates.md#应用本身--product)

| 列 | 含义 |
|---|---|
| `step`、`action` | 次序；`remove`（移除）、`upgrade`（升级）、`replace or remove`（替换或移除）、`change the host`（更换宿主构件）、`ask the publisher`（NVD 没写可以升到哪里的产品，需询问厂商）、`not checked`（没查成） |
| `what to change`、`what of it` | 组件、发布族、宿主构件或产品；发布族的各成员以及各自还剩什么、单独升级需要什么版本，或宿主构件里面有什么 |
| `version in use`、`target version`、`new coordinates` | 从哪个版本到哪个版本；构件迁移过时，最后一列写新坐标 |
| `release lines crossed` | `5.x to 7.x, 2 major versions later`；目标就在当前版本线上时为空 |
| `worst severity`、`known exploited (CISA KEV)`、`findings with a potential path` | 所改对象的发现中的最高严重度、是否已知被利用、有潜在路径的条数。最后一列在没有查过路径时为空，查过而没有找到时为 0 |
| `clears`、`remain`、`brings in` | 目标版本能消除几条、还剩几条、新带来几条 |
| `findings cleared`、`findings that remain`、`why they remain`、`findings brought in` | 各条的编号；还剩的写明原因：没写修复版本、修复版本没有发布过或不在本地哈希索引里、受影响范围读不了，或有修复的版本总体更差 |
| `without leaving the release line` | 目标在另一条版本线上、而当前线上也有版本能改善时，写当前线上最好的版本 |
| `with the whole family` | 有成员没有随之更新时，写全体成员共有的最好版本 |
| `fixed under other coordinates` | 公告在另一个包里写明的修复版本 |
| `merged into` | 组件合并进了哪些查不到已发布版本的文件 |
| `brought in by` | npm 包和 Python 包[由谁要求](output.md#包由谁带入) |
| `identified as`、`verdict`、`notes` | 当前版本认得有多准、上面表格中的结论、注意事项 |
| `why not a lower fixed version` | 公告写了较低的修复版本时，逐个写明[为什么不用它](#为什么不是较低的版本) |
| `only if` | `only if step 3 goes to 3.6.2`：只有第 3 步升到那个版本时，才需要做这一步。第 3 步改用较小的选择也会需要它时，写成 `only if step 3 goes to 2.0 or 1.3` |

算不出建议的不会漏掉：排在各步之后，`action` 为 `not checked`，并写明原因。扫描没有查全，或用了 `--no-upgrades` 时，最后一行的 `action` 为 `INCOMPLETE`，`notes` 写明缺什么，免得把空表当成「没有要做的」。

### 为什么不是较低的版本

公告里的「Fixed in」只针对那一条公告。目标版本高于其中某个修复版本时，组件或发布族的 `lower_fixed_versions` 逐个列出这些较低的版本，写明它是哪几条发现的修复版本（`named_for`），以及所有不用它的原因（`why`：`code`，外加相关发现的编号 `ids` 或相关组件 `components`）：

| code | |
|---|---|
| `still-has` | 这个版本仍有该组件或发布族的这几条发现 |
| `brings-in` | 它有这几条，而当前版本没有 |
| `line-not-named` | 没有任何公告说明它所在的版本线修复了这几条 |
| `not-published` | 包仓库里没有这个版本 |
| `not-in-the-local-index` | 版本清单来自本地哈希索引，里面没有这个版本，不能说明它有没有发布过 |
| `deprecated`、`withdrawn` | 已被发布者弃用、撤回 |
| `pre-release` | 只发布过预览版 |
| `other-build` | 没有当前所用的构建变体，如 `-jre` |
| `no-version-in-common` | 发布族各成员没有共同的这个版本 |
| `not-known` | 以上都不是，结果给不出原因 |

表格和报告只写离目标最近的五个，每个写几条编号；MCP 的 `upgrade_plan` 也是这样。`worst_severity_left` 是目标版本、同一版本线上的版本或全族共有的版本剩下的发现里最高的严重度，`unrated_left` 是其中没有严重度的条数，它们可能更严重。

### 指定的产品

对[指定的产品](candidates.md#应用本身--product)，既没有针对包的公告，也没有版本列表，目标只凭 NVD 记录里的版本范围推算：

- 多数范围写「早于某版本」，该版本就是有修复的版本，如 `2.12.4`。
- 有的范围只写到最后一个受影响的版本，没写哪个版本有修复。这时目标写成 `a version later than 8.0.45`，即取它之后实际发布过的第一个版本。
- 两种都不能离开任何记录时，`action` 为 `ask the publisher`。
- 一条记录可能有两段范围：一段到某个版本为止，另一段从同一版本线上更晚的版本开始。只越过第一段时，这条记录仍算剩余，因为下一个版本可能就在第二段里。
- 范围写了某条版本线之前和之后的版本、唯独没提这条线时，不把这条线当作没有问题的目标，该记录按仍然存在计。
- 有的记录只写了当前这个版本号，没有范围。厂商可能发过不改版本号的补丁（以补丁集交付的产品常见），`notes` 会写明有几条。

这样的版本是否真的发布过、是否有对应的产品版别，没有核对，`notes` 里会说明。

## 版本列表的来源

版本列表来自 Maven Central 上的 `maven-metadata.xml`（指定 `--maven-mirror` 时经由镜像）和 `--maven-repo` 仓库、npm registry，以及 PyPI。

装了本地哈希索引时，`auto` 模式下，索引里既包含公告提到的全部修复版本，又对每个在用版本都有一个同一版本线、同一平台、不受该包任何公告影响的版本时，就用索引，建议中会注明列表截至索引的日期；否则查询仓库。仅有 `2.0.0-RC1` 等预发布版不能证明 `2.0.0` 已发布。

`local` 模式下先用缓存里的版本列表，没有时只能用索引，所以索引中没有的修复版本会让结论成为 `unverified`，而不是 `no-published-fix`；npm 和 Python 的升级建议需要 registry 或缓存中的回答。

Maven Central 上有一批 2000 年代以构建日期为版本号的旧文件（如 `dom4j` 的 20040902.021138）。构件另有普通版本号时，这些文件不计入版本列表：按数字比较它们排在最后，实际上却是最旧的。

## 迁移到新坐标的构件

结论为 `partial`、`no-published-fix` 或 `upgrade-across-major` 的 Maven 构件，是否迁到了新坐标要读它最新一版的 POM，离线扫描时从缓存里读。`relocation-unchecked` 会说明是无法确定是否迁移，还是已知新坐标但读不到它的版本列表或公告。比较新旧坐标时，每个目标版本保留和新引入的发现都计入，两个坐标对同一编号的评级不一致时取较高者。
