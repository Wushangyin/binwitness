# 升级建议

[README](../../README.zh-CN.md) · [English](../upgrades.md) · **简体中文**

对每个有漏洞的组件，binwitness 读取该包的全部公告和实际发布过的版本列表，算出哪个版本能离开这些发现。结果写在 `binwitness.json` 中该组件的 `upgrade` 块里，也是 `components.csv` 的 `upgrade` 列和 SBOM 中的 `binwitness:upgrade` 属性；摘要里的最严重发现同样带上它。

| 结论 | 含义 |
|---|---|
| `upgrade` | 同一主版本线上有更晚的版本不在该包任何公告的影响范围内 |
| `upgrade-across-major` | 只有更晚的主版本线能离开更多公告；不评估兼容性 |
| `partial` | 这条线上最好的版本仍在部分公告范围内，其他版本线也不比它好 |
| `relocated` | 构件已迁到新坐标（其 POM 写明），新坐标下有版本比旧坐标的任何版本都能离开更多公告：`target_package` 给出新坐标，`same_coordinates` 保留针对旧坐标的建议 |
| `no-published-fix` | 这个坐标没有任何已发布版本能离开更多公告（log4j 1.x）：替换或移除 |
| `remove-malicious` | 恶意包：移除，它的任何版本都不算升级。查询该包的公告失败时仍建议移除，附上 `advisories-unread` 提示。该组件计入 `summary.incomplete.upgrade_advisories_not_read`，MCP 返回 `lookups_complete: false` |
| `unverified` | 读不到版本列表或公告（有一条不是记录，或受影响版本写成读不了的形式）；读到了的话，列出公告自己写的修复版本，未经核实 |

## 目标版本的选法

- 候选是比当前版本更晚的已发布版本。除非当前用的就是预发布版，否则不考虑预发布版，也不考虑已弃用的 npm 版本和已撤回（yanked）的 Python 版本。只有某个预发布版能离开更多公告时，会在注意事项中点名。
- 每个候选都拿该包的全部公告来核对，包括不影响当前版本的那些，所以不会建议一个被更晚公告覆盖的版本。按严重度加权，剩余发现最少者胜出（一条严重压过任意条高危；没有评级的按中危计）；相同时取最低版本。
- 版本线按版本号的第一个数字划分（`2.x`）；日历式版本（`20231013`）算一条线，npm 和 Python 的每个 `0.y` 各算一条线。只有更晚的版本线既优于在用版本、又优于当前线上最好的候选（如有），才给出 `upgrade-across-major`。当前线上最好的候选也优于在用版本时，会一并列出。
- 公告写了、但从未发布的修复版本（某个分支已停止发版，或包改名后修复登记在旧名下）列入 `fix_versions_not_published`，从不作为建议。
- 变体构建在迁移坐标后也保留原变体。Guava 的 `-jre` 构建沿用 `-jre`，驱动的 `.jre11` 构建沿用 `.jre11`。目标版本不再带变体后缀时，标记 `flavor-dropped`。当前版本没有变体、而最佳目标带变体（`1.2.83_noneautotype`）时，注意事项会说明并列出其他选择。几个变体效果相同时全部列出（`33.7.2-android or 33.7.2-jre`）。
- 同一 group、同一版本的 Maven 构件（`spring-core`、`spring-web`、`spring-webmvc` 5.3.4）是一起发布、一起升级的，因此算作一个发布族，只给一个目标：所有成员都发布过的某个版本，按全体成员的公告来选。发布族列在 `upgrade_families` 中，每个成员在 `upgrade_family` 中写明所属的族，`per_member` 给出各成员单独升级时需要的版本。有成员停止发布时，注意事项会说明。

## 注意事项

注意事项写明建议本身不知道的情况：

- 打包在别的构件里的组件要随宿主一起换
- 被修改过的 jar 可能带有本地改动
- 声明出来的坐标未经核实
- 经同一文件的另一个坐标查到的发现，其修复版本单独列出
- 开发依赖可能并不随产品交付
- 要求某个 npm 包或 Python 包的一方可能不接受目标版本（见[包由谁带入](output.md#包由谁带入)）
- 目标版本的许可证比当前版本更严、或是 binwitness 不认识的许可证时，两边的许可证都会写明（`license-changes`，例如 Elasticsearch 7.11 从 Apache-2.0 改成了 Elastic-2.0 或 SSPL-1.0）。两边都以包仓库登记的为准，查许可证时才核对。

## 版本列表的来源

版本列表来自 Maven Central 上的 `maven-metadata.xml`（指定 `--maven-mirror` 时经由镜像）和 `--maven-repo` 仓库、npm registry，以及 PyPI。

装了本地哈希索引时，`auto` 模式下只要索引里包含公告提到的全部修复版本，就用索引，建议中会注明列表截至索引的日期。仅有 `2.0.0-RC1` 等预发布版不能证明 `2.0.0` 已发布。

`local` 模式下索引是唯一的列表，所以索引中没有的修复版本会让结论成为 `unverified`，而不是 `no-published-fix`；npm 和 Python 的升级建议需要 registry 或缓存中的回答。

## 迁移到新坐标的构件

结论为 `partial`、`no-published-fix` 或 `upgrade-across-major` 的 Maven 构件，是否迁到了新坐标要读它最新一版的 POM，离线扫描时从缓存里读。`relocation-unchecked` 会说明是无法确定是否迁移，还是已知新坐标但读不到它的版本列表或公告。比较新旧坐标时，每个目标版本保留和新引入的发现都计入，两个坐标对同一编号的评级不一致时取较高者。
