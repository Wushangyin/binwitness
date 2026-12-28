# 本地数据集

[README](../../README.zh-CN.md) · [English](../datasets.md) · **简体中文**

不做任何设置时，binwitness 向在线服务查询并缓存每个回答，所以缓存中恰好是你的扫描用到过的内容。也可以把整个数据集保存在本地：

```
binwitness db sync osv-maven kev      # 部分数据集
binwitness db sync all                # 全部数据集
binwitness db sync                    # 更新已安装的数据集
binwitness db status                  # 装了什么、多旧、多大、下次同步会做什么
binwitness db remove osv-npm
```

| 数据集 | 内容 | 大小 |
|---|---|---|
| `osv-maven` | Maven 包的 OSV 漏洞公告 | 下载 10 MB，占用 13 MB |
| `osv-npm` | npm 包的 OSV 漏洞公告，含恶意包报告 | 下载 210 MB，占用 250 MB |
| `osv-pypi` | Python 包的 OSV 漏洞公告，含恶意包报告 | 下载 40 MB，占用 48 MB |
| `kev` | CISA 已知被利用漏洞目录 | 2 MB |
| `maven-hashes` | Maven Central 上每个 jar 的 SHA-1（以 [Trivy java-db](https://github.com/aquasecurity/trivy-java-db) 打底，再加上中央仓自身索引的新增部分） | 下载 1 GB，占用 1.5 GB；之后每一两周 10-50 MB |
| `nvd` | 指名了应用（CPE）的 NVD CVE 记录，用于[候选](candidates.md) | 下载 235 MB，占用 225 MB；之后每天 15 MB |
| `cvelist` | CNA 发布的 CVE 记录原文（[cvelistV5](https://github.com/CVEProject/cvelistV5)），用于 [NVD 还没配 CPE 的候选](candidates.md#nvd-之前cna-的记录)；需先装 `osv-maven` | 下载 650 MB，占用 130 MB；之后每天约 5 MB |
| `spring` | Spring 各项目的安全公告（[spring.io](https://spring.io/security)），取每条点名的模块和版本，用于[候选](candidates.md) | 下载 260 kB，占用 140 kB |
| `fixes` | CVE 记录和 OSV 公告引用为修复的 GitHub 提交、以及 Apache Tomcat 安全页列出的提交改动了哪些类，用于[候选](candidates.md)和[可达性](reachability.md#读哪些提交)；需先装 `nvd` 和 `osv-maven`，CNA 记录引用的提交还需 `cvelist` | 从 github.com 取约 6200 个提交，首次需半小时以上：下载 70~120 MB，占用 2.9 MB |

分组：`vulns`（三个 OSV 数据集和 `kev`）、`java`（`osv-maven`、`kev`、`maven-hashes`）、`all`（以上全部再加 `nvd`、`cvelist`、`spring` 和 `fixes`）。数据集保存在 `~/.cache/binwitness/datasets`（可用 `--db-dir` 或 `$BINWITNESS_DB` 指定）。

## 选择由谁回答查询

`scan --lookup` 决定如何使用数据集：

| 模式 | 行为 |
|---|---|
| `auto`（默认） | 先查已安装的数据集；其余内容以及数据集不覆盖的内容联网查询。没有数据集时等同于 `online` |
| `local` | 完全不联网：先查已安装的数据集，再查响应缓存。等同于 `--offline` |
| `online` | 忽略已安装的数据集，只用来判断[哪些 Maven 名称是公开的](network.md#不确定是否公开的-maven-名称)。配合 `--offline` 时，用缓存原样重放之前的一次联网扫描 |

### 仍然需要联网的查询

数据集覆盖按哈希识别 jar、漏洞匹配和 KEV 标记。有些查询仍然需要联网，或需要之前联网扫描留下的缓存：哈希索引中没有的 jar 在中央仓公布的校验和、构件本身没写明的许可证、重新构建的 jar 与其发布件的逐条比对、`--class-search`，以及随项目拷入的 JavaScript 文件。许可证和依赖可以[拿到另一台机器上查](network.md#不联网的机器)。

`local` 模式下，既不在数据集中、也不在缓存中的内容会被略过，并在警告中计数；因此未能识别的 jar 会注明这一点，因为联网扫描可能认得出它。

### 装了索引时怎样定名

装了哈希索引时，索引中有的 jar 只由 jar 本身和索引定名，不查 deps.dev，也不看缓存，所以 `local` 扫描不论缓存里有什么，同一个 jar 的组件名都相同，`auto` 与 `local` 定名一致。

索引中没有的 jar 依次查 deps.dev（列出同一文件的全部坐标，但不收分类器 jar，如 `json-lib-2.4-jdk15.jar`）和 Maven Central 搜索。

`maven-hashes` 和 `osv-maven` 里的名称都是公开的，所以每次同步之后，联网查询时[可以发送的名称](network.md#不确定是否公开的-maven-名称)会增加。`--lookup online` 时也为此读取这两个数据集。

索引里只有重新发布的副本、jar 本身又没有能被索引印证的指向原件的线索时，`local` 与 `online` 两种扫描得出的组件名仍可能不同：`online` 扫描识别 jar 时不读索引，而 deps.dev 会列出其他坐标。

### 结果中的数据时效

在线服务的每个响应都连同获取时间一起缓存，结果中记录每个数据源用到的最旧和最新数据。

结果中记录了读过哪些本地数据集以及它们的时效（`data_sources.local`）；`online` 扫描的候选也取自本地数据集，同样记录。结论查自哪里看 `options.lookup`。数据集超过七天未同步会产生警告，多个数据集合并成一行。

## 更新机制

发布方允许的地方都做增量更新。

### OSV、KEV 和 Spring

OSV 维护一份按修改时间排列的记录清单，所以每次更新只取上次以来改动过的记录。改动超过 5,000 条，或距上次完整下载已满一个月时，改为重新下载整个压缩包，这样也会去掉上游已删除的记录。

KEV 目录和 Spring 公告都很小，每次整份获取；spring.io 修订公告时不注明修订日期，所以按内容比对，有变化就整份替换。

### 修复提交

同步 `fixes` 时，保存的内容格式损坏的提交，以及 1.3.0 之前的版本读过的提交（它们会读错 git 加了引号的路径），会重新获取。

1.3.0 到 1.3.2 读过的提交，1.3.3 只重新获取其中把 `resources`、`webapp` 这类现在不再算主代码的 `src/main` 目录下的文件计为主代码的。路径中有 `src/main/<源码目录>/` 时优先按它认类，只有路径中没有 `src` 目录时才按顶层 `java/` 的 Ant 布局认类。数据集和 diff 缓存中旧规则误认的条目读取时就地纠正，离线也能用，不为此重新下载。

读不了的提交（找不到、太大）不重新获取。

从 1.10.1 起，OSV 已归属到包的 CVE，其修复提交也在这个数据集里：OSV 公告或 NVD 记录引用的，以及 Tomcat 安全页列出的。用 `--offline` 或 `--lookup local` 扫描时，修复改动了哪些类只能从这里得知。拉取请求不在其中，联网扫描时才取。

CNA 记录引用的提交只在装了 `cvelist` 时才读：先同步 `cvelist` 再同步 `fixes`（`all` 就是这个顺序）。同步带来了 `osv-maven`、`nvd` 或 `cvelist` 的新记录、却没有同步 `fixes` 时，会写明这些记录引用了多少个 `fixes` 还没读的提交。

GitHub 限制单个地址的获取量：提交每次只并发取几个，GitHub 不再应答时，同步保留已取到的部分，下一次从那里接着取。Tomcat 安全页每次同步整页读取。

### NVD

NVD 每年发布一份数据，另有一份最近八天改动过的记录。第一次同步读取每一年的数据；之后只要副本不超过七天，就只读改动记录，其摘要没变时连它也跳过。更旧的副本从各年的数据重新建。每份数据都用 NVD 在旁边公布的 SHA-256 校验。

0.4.3 及更早版本存下的副本没有 NVD 给修复提交打的标签，下次同步时会整份重新下载（约 235 MB）；下载完成前，以及任何时候没有网络时，照常使用手头的副本。

### cvelist

CVE 项目发布 cvelistV5 的方式是：每天午夜一份全部记录的快照、每天的改动，以及当天午夜以来每小时的改动。`cvelist` 第一次同步下载最新快照（约 650 MB）和当时这一小时的改动；之后的同步按天补上副本缺的每一天的改动（每天约 5 MB），再加最新一小时的。每天的改动至少保留七周：副本落后超过 40 天，或缺的某一天已不再提供时，重新整份下载。

约 40 万条记录中，只保留可能落到 Maven 包的记录正文（约 3.9 万条）：OSV 已归属的、点名了 Maven 包或 CPE 的、点名的产品名也出现在 OSV 已归属 CVE 中的，以及厂商公告点名的。其余只保留编号、CNA、日期和产品名。之后 OSV 的归属让某个产品名变成已知时，其名下记录的正文从仓库逐条补取，每次同步最多 1,000 条；`db status` 写明还剩多少。

同步先读仓库的发布列表，副本已是最新一期、且 OSV 的归属没变时，不再做别的。

### Maven Central 哈希索引

哈希索引以 Trivy 的 java-db 打底，它每天整体重建为一个 1 GB 的文件，没有增量形式。此后每次同步只应用 Maven Central 每一两周在自己的索引中发布的新增部分（每份 10-50 MB，中央仓会保留几个月的），这样不必重下 1 GB 也能保持最新。底库本身每 180 天重新下载一次（`--hashes-every DAYS`），或在指定 `--full` 时重下。

如果中央仓重置了索引，或者本地副本比中央仓仍保留的新增部分还旧，同步会停下来提示使用 `--full`，不会自行开始 1 GB 的下载。

Maven Central 限制单个地址能下载的索引量。所以同步最多每周检查一次新增部分，每应用完一份就保存进度。如果中央仓回复已达上限（HTTP 429），同步立即停止并告诉你何时再试：提前重试只会延长封禁。

### 下载

大文件（OSV 压缩包、cvelist 快照、哈希索引底库）在服务器支持按范围下载时，切成 8 MB 的块，用四个连接同时下载：单个连接常被压到远低于线路的速度，这样慢连接只拖住一块，拖不住整个文件。所有块都已开始下载后，空闲的连接会把速度不到常见速度一半的那块的剩余部分再下一遍，哪边先下完就用哪边；重复下载的字节合计不超过一块。

在终端里，下载时显示进度条、速度和剩余时间，下载完建索引时也在同一行显示进度。输出到文件、管道或 CI 日志时，改为每完成一成写一行普通文本。

连接中断时从断点续传，中途放弃的同步在下次运行时接着做，期间文件变了的除外。断点续传收到 HTTP 416 时，只有 `Content-Range` 中的总长度与本地文件大小一致才算完成，否则从头下载。

同步失败时保留已安装的副本。同一目录同一时间只能运行一个 `db sync` 或 `db remove`，第二个会直接拒绝，而不是排在一个在慢速线路上可能要下一小时的下载后面等待。

## 来源与条款

每个数据集都由你的机器直接从发布方下载，并遵守发布方的条款：OSV 来自 Google 的公共存储桶（每条记录带有其来源数据库的许可证），哈希索引来自 Aqua Security 在 ghcr.io 上的 `trivy-java-db` 镜像和 Maven Central 的索引，KEV 目录来自 CISA，CVE 记录来自 NVD 的数据源和 CVE 项目在 GitHub 上的 cvelistV5 仓库，Spring 公告来自 spring.io，修复提交来自 github.com，Tomcat 安全页来自 tomcat.apache.org。

binwitness 使用 NVD 的数据，但未经 NVD 认可或认证。
