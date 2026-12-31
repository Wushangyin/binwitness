# NVD 候选

[README](../../README.zh-CN.md) · [English](../candidates.md) · **简体中文**

发现是指名到组件所属包的公告。有些 CVE 始终没有这样的公告：GitHub 没审核，或者根本没有记录，NVD 只按产品描述它，即一个 CPE（`vendor:product`）加一个版本范围。当 OSV 归到某个包名下的 CVE 显示出某个 CPE 时，binwitness 就把这个包与该 CPE 关联起来，再把 NVD 中该 CPE 覆盖组件版本的其他记录列为候选。在[示例扫描](output.md#终端摘要)里，34 个组件中有 22 个学到了 CPE，出来两条记录：

- CVE-2023-35116，在 jackson-databind 2.9.10 上，经由 CPE `fasterxml:jackson-databind`。该包带 CPE 的 77 个 CVE 全部带有它。NVD 把这条记录标为有争议：厂商不承认它是漏洞。
- CVE-2026-62380，经由 `netty:netty`（NVD 给 netty 所有模块用的同一个 CPE）。记录正文点名了模块 `io.netty:netty-codec-socks`，所以 netty 的其他 16 个模块不列入。它留在 netty-all 上，因为 netty-all 的 jar 里有记录点名的两个类；并按点名落到 netty-all 内含的 netty-codec-socks 上：这个模块自己没有任何 CVE 可以用来学 CPE。

## CPE 怎样与包关联

一个 CPE 要同时满足以下几条才与包关联：

1. 在该包带 CPE 的 CVE 中至少占 30%，且数量至少是该包最常见 CPE 的一半（同一产品可能有好几个名字）；
2. 在 OSV 归到任意包名下的该 CPE 的 CVE 中，至少一半属于该包所在的项目或其子项目（Maven 取 groupId 的前三段，`org.apache.tomcat.embed` 因而算作 Tomcat 的；npm 取 scope）：捆绑了多个库的产品会收集许多项目的 CVE；
3. 在该项目带 CPE 的 CVE 中至少占四分之一；
4. 在该包带此 CPE、且两边都给出版本的 CVE 中，至少一半的 NVD 对该 CPE 给出的版本与 OSV 在同一生态下对该包给出的版本相交。相交指修复版本相同，或某一方写出的版本（范围边界、列出的版本）同时落在两边的范围内。捆绑该包的产品按自己的版本号发版（10.x 的套件里装着 2.x 的库），该包没有哪个版本落在其中。摘要给出因此被拒的关联数。

从不拿包名去比产品名。没有这类历史的包不出候选，摘要把它计为未检查。只从一个 CVE 学到的关联标为「只依据一个 CVE」，是最弱的一种。

## 迁移过坐标的构件

迁到新坐标的构件是同一个库换了坐标继续发布，为其中一方学到的 CPE 对双方都成立。例如 `com.mysql:mysql-connector-j` 自己的 CVE 太少学不出 CPE，而它接替的 `mysql:mysql-connector-java` 有很多。

迁移只写在旧坐标最后一版的 POM 里（`<distributionManagement><relocation>`），而那一版没有 jar。对于 OSV 有公告的某个包，若它与组件 artifactId 相同而 groupId 不同，或 artifactId 只差最后一个词写到多长（`-j`、`-java`），并且它有组件没有的 CPE，binwitness 就读这份 POM；反方向时读组件自己的。

这样得到的组件对，落到方式是「为迁移坐标学到的关联」：`learned_for` 写关联是为哪个包学到的，`relocated_by` 写哪份 POM 声明了迁移。读不到的 POM 由摘要计数；离线扫描中，就是缓存里没有的那些。

## 不列入的记录

以下记录不列入：

- NVD 已驳回（Rejected）的；
- 任何一个已安装的 OSV 数据集把该 CVE 归到某个包名下的（含已撤回的公告；归到组件所在项目的另一个模块时见[下文](#归到另一个模块的-cve)，归到同一个包的其他版本时见[后文](#nvd-含osv-不含的版本)）；
- 本次扫描已经报告的，不论用的是它自己的编号还是别名；
- CPE 属于其他语言运行时的（Maven 包上的 `target_sw` 为 `node.js` 之类）。

NVD 标为有争议的记录保留并标出。NVD 只在与另一产品（平台）同时出现时才列出的 CPE，标为有条件，包括在同一节点内要求两者同时出现的情况。多条匹配覆盖同一版本时，先选无条件的，再优先选有明确起点的。

## 归到另一个模块的 CVE

OSV 常常只把一个 CVE 归到项目的另一个坐标下：整个发行版，即没有 jar 的 POM 或分发包（`org.apache.tomcat:tomcat`）；模块以前或后来的名字（`spring-cloud-gateway-server-webflux`）；或者缺陷所在的模块，而交付物里是把它打包在内的另一个 jar（`tomcat-embed-core` 里有 `tomcat-catalina` 的类）。

OSV 对那个坐标的公告涵盖 Maven 组件的版本，并且满足下面一条时，就为该组件核对这个 CVE：

- 组件已关联的 CPE 能通到它，或在 NVD 尚未分析时，CNA 记录自带的 CPE 能通到它（groupId 前三段相同），而且 OSV 列出了这个版本本身，不只是范围盖住它；
- 那个坐标与组件的 groupId 相同。改过名、或从别的模块拆出来的模块，自己名下没有可以用来学 CPE 的 CVE。

OSV 对组件自身的模块已有判断时以它为准：公告列的是该模块的另一个构建时（组件是 `bcprov-jdk15on`，公告列 `bcprov-jdk18on`），看那个构建的版本。

项目早已停用的坐标，公告常写成从第一个版本起、没有终点（`io.netty:netty`），后来的版本也全被盖住。公告里另一个模块的范围在同一条主版本线上已经结束，且终点不高于该版本时（`netty-codec` 止于 4.1.68），停用坐标对该版本不算数；公告逐个列出了该版本的除外。

那个坐标在该版本有没有 jar，先看哈希索引；索引里没有该版本时（索引每个文件只记一个坐标，别处重新发布过的版本在原坐标下就没有文件），读该版本 POM 的 `<packaging>`；`local` 扫描只读缓存。只有索引不比该版本旧时，才据此认定从未有过这个版本。

### 凭什么列为候选

须有下列依据之一，写在 `sibling_evidence`：

| `sibling_evidence` | 凭什么说缺陷在这个组件里 |
|---|---|
| `fixed_classes` | jar 里有修复改动过的类；对方模块有 jar 时，还须是它自身的类 |
| `named_classes` | 同上，换成记录点名的类 |
| `listing` | 以上两项都说明不了时，jar 里至少有对方模块一半的类 |
| `another_build` | 公告说的是组件自身模块的另一个构建 |
| `modules_named` | 记录或厂商公告点名了组件的模块 |
| `fixed_classes_not_in_sibling` | jar 里有修复改动过的类，其余改动过的类所在的包也都有，而对方模块的 jar 里一个也没有 |
| `fixed_classes_only` | jar 里有修复改动过的类，其余改动过的类所在的包也都有，但读不到对方模块的类清单，无法比对。最弱的一种，标记为 `sibling_not_compared` |

对方模块的类取自交付物里它的 jar，或用范围请求读取的已发布 jar 的文件目录。没有比对过的，或对方模块里没有任何修复改动过的类的，遇到下列反证之一就不列：厂商写明该版本不受影响；记录或厂商点名的模块既不是组件的，也不是公告的；已有发现把这个 CVE 落在交付物的另一个模块上；OSV 同时把它归给了某个有 jar 的模块（`tomcat` 之外还有 `tomcat-embed-core`）。

厂商在 CVE 记录里直接写出 Maven 坐标（`packageName`），且坐标旁边的版本包含组件版本的，也算厂商点名了模块。CVE-2026-23903 在 OSV 里归到 `shiro-spring`，Apache 的记录写的是 `shiro-web`。已知修复改动了哪些类、而组件的 jar 里一个也没有时不算：CVE-2025-33042 的记录写的是 `org.apache.avro:avro`，修复的代码在 `avro-compiler`。

记录点名、但对方模块里没有的类不作依据：netty-codec 里就有 netty-codec-mqtt 的缺陷所经过的基类。记录点名的类是对方模块的、而组件 jar 里一个也没有时，jar 与对方模块共有的修复类也不作依据。记录里的名字不能确定是本项目的类时，不用来否定修复改动的类全都在内的 jar：记录也会写到利用时用到的别家的类。

对方模块里没有这样的类、或读不到它的类清单时，修复的每个提交单独看：

- 还被其他 CVE 引用的提交不算：一次发版的提交可能同时修十几个缺陷。
- 没有改动 jar 里任何一个类的提交不作依据，也不作反证：它可能属于另一条版本线。
- 改动了 jar 里的类的提交，其余改动过的类所在的包 jar 里也必须都有。CVE-2021-21295 是 HTTP/2 的缺陷，修复时也改了 HTTP/1 的解码器；`netty-codec-http` 4.0 有这个解码器，但没有 HTTP/2 的包。

坐标没有 jar、且有 CPE 通到该 CVE 时，jar 里有一个修复改动过的类即可。

修复提交属于项目的另一条代码线、jar 里根本没有它的包时（Netty 3 的 `org.jboss.netty` 之于 `io.netty`），不作依据。

### 这类组件对记录什么

这类组件对的 `basis` 为 `sibling`，并写明 OSV 把该 CVE 归在哪些坐标下（`attributed_to`）、其中有没有带 jar 的（`sibling`：`aggregate`；没有 jar 的为 `umbrella`；不清楚的为 `unknown`）、依据什么（`sibling_evidence`），版本取 OSV 对那个坐标给出的（`versions_from` 为 `osv`）。

CPE 能通到、但没有成对的，在摘要的 `pairs_left_out` 里按下列名称计数，警告里则用文字说明：

- `sibling_classes_not_in_jar`：jar 里缺少该 CVE 或其修复涉及的类，或缺少那个模块的大部分类
- `sibling_not_read`：读不到它的 POM 或目录；离线时警告写明联网扫描能判定其中多少对
- `sibling_not_told`：无从判断，没有发布 POM，或组件自己的条目未知
- `sibling_module_undetermined`：无从判断该 CVE 在项目的哪个模块
- `sibling_on_another_module`：该 CVE 落到了另一个模块上

`siblings_not_read` 计读不到的 POM 和目录数；`pairs_not_told_because` 写明无从判断的原因：`offline`（离线且缓存里没有）、`name_not_sent`（名字没有发出去）、`unreadable`（读到了但解析不了）、`failed`（服务没有应答）、`not_published`（该版本没有发布过）、`jar_not_opened`（组件自己的 jar 没有打开）。摘要在候选旁边给出对数，一对指一条公告和一个组件。

## 无法归属到模块的公告

有些公告针对交付物里某个库所属的项目，却无从判断缺陷在哪个模块。已知被利用的 CVE-2022-22947 就是一例：OSV 把它归到没有 jar 的 `org.springframework.cloud:spring-cloud-gateway`，而交付物里是 `spring-cloud-gateway-server` 2.2.9。binwitness 不猜是哪个模块，而是把这类公告单独列出：既不是发现，也不是候选，不进任何漏洞数或候选数，也不影响门禁。

```
not placed   2 advisories on projects that the delivery holds modules of, where nothing tells which module has the flaw; neither findings nor candidates: org.springframework.cloud:spring-cloud-gateway: CVE-2022-22947 (known to be exploited), CVE-2021-22051 (unplaced_advisories in binwitness.json); 8 others only counted, each with the reason (unplaced_advisories_not_listed there)
```

`binwitness.json` 的 `unplaced_advisories` 按公告所在的坐标一行（共有同一个 CVE 的坐标合为一行），写明该坐标的 jar 是什么情况、有哪些 CVE 和 OSV 给出的版本、交付物里同一 groupId 下有哪些模块，以及它们是不是同一个项目。是不是同一个项目按父 POM 判断，自身另有版本号、下面挂着互不相干项目的父 POM 不算；不写父 POM 的构建（如 Gradle）无从判断，这些行排在能确定的后面。两组里都是含已知被利用 CVE 的排在前面。[`report`](output.md#reporthtml) 把它们放在候选一节，MCP 服务的 `list_candidates` 也会给出。

一个 groupId 下可能有许多项目，它们的公告会碰巧涵盖彼此的版本，所以其余的只计数，逐条写在 `unplaced_advisories_not_listed` 里，`reason` 取下列第一个符合的：

| `reason` | 含义 |
|---|---|
| `told_already` | 该 CVE 在本次结果里已是发现或候选 |
| `version_not_affected` | 记录或厂商公告写明该版本不受影响；或只有早已停用的坐标涵盖该版本，而另一个模块的范围到该版本已经结束 |
| `module_delivered` | 公告所指的模块就在交付物里，其版本不在公告范围内 |
| `names_another_module` | 记录或厂商公告点名了别的模块 |
| `fixed_classes_not_delivered` | 修复改动的类或记录点名的类不在交付的 jar 里 |
| `range_from_the_first_version` | 只凭一个没写明起始版本线的范围涵盖该版本 |
| `jar_not_delivered` | 公告所指的模块有这个版本的 jar，交付物里没有 |
| `no_jar_of_this_version` | 公告所指的模块有 jar，但没有这个版本的 |
| `another_project` | 按父 POM、双方各自发布过的版本，或交付物里的另一个模块判断，公告针对的是该 groupId 下的另一个项目 |

已知被利用的 CVE 也照此处理，没有例外。

## NVD 含、OSV 不含的版本

OSV 把 CVE 归到组件自己的包名下时，版本以 OSV 为准，因为它比 NVD 更常正确。NVD 的范围含组件版本而 OSV 不含时，只有同时满足以下几条才列为候选，`basis` 为 `ranges_differ`：

1. OSV 对该包的公告有效，版本范围都读得懂，且没有一条涵盖该版本；
2. NVD 的范围涵盖它，且不带平台之类的条件；
3. 该范围的起点与该版本在同一条主版本线上，或者厂商的记录明确写了该版本受影响；
4. 厂商的记录没有写明该版本不受影响（默认状态不算写明）；
5. OSV 没有把这条主版本线上的起点或终点说得更准。CVE 记录也由 GitHub 发布，并且有下列情形之一时，以 OSV 为准：
   - OSV 在这条线上的起点高于该版本，而 NVD 的起点只是这条线的开头（`1.0.0`）：`axios` 的 CVE-2026-39865 出在 HTTP/2 里，1.13.0 才有；
   - OSV 在这条线上的终点不高于该版本，而 NVD 的范围从这个终点之前开始：`ws` 的 CVE-2021-32640 在 5.2.3 和 6.2.2 里都修了，NVD 只写了 6.2.2。

`osv_versions` 和 `cna_versions` 与 NVD 的 `versions` 并列给出，便于对照。例如 tomcat-embed-core 9.0.41 上的 CVE-2025-31651，NVD 和厂商都从 9.0.0 起，OSV 从 9.0.76 起。不满足条件的只计数（`pairs_left_out` 里的 `osv_range_differs`）。

## 有佐证的组件对

组件对在不只靠学到的关联站得住时，标为 `corroborated`（佐证）。须同时满足：

1. 有记录写明受影响版本从哪里开始，且起点与组件在同一条主版本线上：NVD 的范围、该组件对版本所出自的公告，或者 CNA 自己的记录（整条记录只讲一个产品时；NVD 常把 CNA 分线列出的范围并成一段，如 `8.5.0` 到 `9.0.121`）。下界敞开的范围盖住了旧版本，却没有谁明说过它受影响；
2. 没有任何指向别处的迹象：记录未被争议，组件对不是「须与其他产品同用」，也不带下文的任何标记；
3. 以下之一把缺陷落到这个 jar 上，`corroborated_by` 写明是哪一种：
   - `fixed_classes`：组件的 jar 里有记录所引修复提交改动的类（NVD 标为补丁的提交，NVD 尚未分析时取 CNA 记录引用的提交），且关联不只靠一个 CVE。`sibling` 组件对要求是 OSV 所指那个模块自己的类，记录引用的任何提交都算：OSV 收录的公告已经把这个 CVE 落在该项目上；
   - `vendor_advisory`：厂商自己的公告点名的就是这个模块，且未发现 jar 里缺少修复所改的类。

七份交付物的候选（3,627 个组件对）中，407 对有佐证，371 对凭修复所改的类，36 对凭厂商公告。其中 292 对在 `tomcat-embed-core` 上，涉及 37 个 Tomcat CVE：2026 年还没有已审核公告指名到包的，以及 OSV 记在 `tomcat-catalina`、`tomcat-coyote` 名下的旧 CVE，版本取记录所列，类取其提交所改。

这些交付物里的 Tomcat 版本，Apache 列出的 CVE 有 56% 报为漏洞，报为漏洞或有佐证候选的合计 93%。

有佐证的组件对仍是候选，不计入漏洞数：没有已审核公告指名这个包，也不比较类的成员，所以修复改动的代码在旧版本里尚不存在时看起来一样。`summary.candidates` 给出计数（`corroborated`、`pairs_corroborated`、`pairs_corroborated_by`），`candidates.csv` 有对应的列。

## 记录点名的模块

记录正文点名了什么，也会读出来。正文点名了该包所在项目的 Maven 模块时，无论用的是坐标（`groupId:artifactId`）、带构建后缀的 artifactId（`bcpkix-fips`、`bcpkix-jdk18on`），还是源文件所在的目录（`aws-android-sdk-core/src/main/java/...`），候选都只落在这些模块上，扫描里是它的哪个构建都算：这些模块即使学不到 CPE 也会落到，项目的其他模块则不列入，除非其 jar 里有记录点名的类（合集 jar）。

只点了构建名的，按 OSV 和手边 jar 所知的该模块 groupId 定位，装了哈希索引时也查它；定位不了的不予理会。包名以所点模块名开头的照样算（`bc-fips` 是 FIPS 版的 provider，对应 `bcprov`），拿不准时宁留不删。

只点了不带构建后缀的 artifactId（如 `camel-http`）不据此剔除任何组件对：这类记录点的常常是漏洞的触发路径，缺陷本身在共享模块里。摘要给出因此不列入的组件对数。

## 标记

以下五项只做标记，不据此取舍。

### 与发现同一缺陷

记录引用了该组件某条发现的 CVE，或那条发现的记录引用了这条候选（同一缺陷复制到别的产品里会另编一个 CVE）。

### 只点名其他语言

记录点名的是其他语言的绑定（Go 客户端、C 库），没有点名该包自己语言的。在绑定列表里（「go bindings」「nodejs and D lang bindings」），语言名不论大小写都算，JavaScript 也算；在别处，JavaScript 在 Java 库的记录里太常见，说明不了什么。Java ME 算其他语言。

### 点名的类不在此 jar 中

记录点名了类（`org.example.Foo`，或由三个及以上单词组成的名字，如 `UrlFilenameViewController`），而该 jar 一个都没有。比对不分大小写，重定位（shade）后的副本也算。

jar 里有其中任何一个类时，其余的不再列出：记录常常在有缺陷的类旁边顺带点名 JDK 或应用自己的类。Java 平台自身的类（`OutOfMemoryError`）从不算缺失。

两个单词的名字只有在本次扫描的某个 jar 里确有同名类时才算类名，而且只有记录点名了它的成员（`HTTP2Flusher.terminated`）或修复改动了它时，缺了才算缺失：`WebFlux` 是产品名。

shade 进另一个 jar 的库（netty-all 里的 netty-codec-mqtt），按包目录归属类。目录路径中的各段包含 artifactId 的全部单词时（如 `io/netty/handler/codec/mqtt`），该目录及子包的类都归该库。多级匹配时取最深一级。jar 里没有哪个库能这样单独认领的类，可能属于其中任何一个，对哪个库都不算缺失。

类缺失也可能另有原因：记录点名的是别的库的类（反序列化漏洞里的 gadget），或者该类在比当前更晚的版本才加入，这时当前版本里也就没有这个缺陷。

### 厂商公告点名了别的模块

装了 `spring` 数据集时，Spring 自己对该 CVE 的公告点名了该项目的模块，却没有点这一个。

公告点名的模块按名落到，如同记录点了它们；但不据此剔除任何组件对：厂商点的可能是功能的使用入口，而不是修复实际改动的共享模块（CVE-2025-41232 的修复只改了 `spring-security-core`，公告点的是 `spring-security-aspects`）。点名了模块且 OSV 也有归属的 Spring 公告中，有 23/137 条与 OSV 所列的包一个都不重合（2026 年 10 月）。

### 修复改动的类都不在此 jar 中

装了 `fixes` 数据集时，读取记录所引用的、该项目自己仓库里的 GitHub 提交，取其修改、删除或改名的主代码类（按修复前的类名；NVD 给某些提交标了 Patch 时只取这些提交），而该 jar 一个都没有。

主代码包括 `src/main/` 下 `java`、带版本号的 Java 或 JDK 目录（如 `java17`、`jdk1.4`）、`kotlin`、`groovy` 和 `scala` 中的 Java 文件，以及 Tomcat 这类 Ant 构建顶层 `java/` 中的 Java 文件。`resources` 或 `webapp` 中的模板不计入。

NVD 尚未分析的记录，其 CNA 记录引用的提交，只在 OSV 已归属、且产品名相同的 CVE 所引用的仓库里才算；Apache Tomcat 的安全页为该 CVE 列出的提交也算。

OSV 归到某个模块、而 OSV 还知道该项目其他模块的 CVE（即上文会落到别的模块 jar 上的那类），其 OSV 公告和 NVD 记录引用的提交，在 NVD 标了 Patch、或该项目另有公告引用同一仓库时也算。

多版本 jar 的版本目录、重定位副本，以及按上文可能属于该库的类，都算。修复新增的类单独列出、不拿来查，因为受影响的版本本来就没有它们。

jar 里有其中一部分类的不标记：修复常常顺带改了各模块共用的类。类缺失也可能另有原因：它在较早的版本里叫别的名字，或者被引用为修复的提交并不就是修复本身。

在[下文](#新-cve-往往先出现在候选里)那份交付物的候选中，656 个组件对里标出了 102 个，其中经复核的 73 个没有一个被判为成立或可能成立。三份交付物中 Apache Tomcat 的记录落到的 70 个组件对里，落在修复没改动的模块上的 39 个全部标出，其余的一个也没标。

## 怎样看候选

候选是供人工复核的线索。CPE 指的是产品，产品可能比组件宽：一个 CPE 可能代表一个框架的所有模块（如上面的 netty），也可能代表某厂商多种语言的驱动。候选不计入发现，不参与 `--fail-on`，也不写进两份 SBOM 和 `vulnerabilities.csv`。助手对候选的判断可以记成[审阅记录](mcp.md#审阅记录)。

它们写在 `binwitness.json`（`candidates`，每条关联的依据在 `candidate_links`）和 `candidates.csv` 中。

`candidates.csv` 的「学到的关联」列形如 `3/6 / 3/4 / 3/6; versions meet on 3 of 3`：该包带此 CPE 的 CVE 数 / 带任意 CPE 的 CVE 数，该 CPE 已归属 CVE 中同一项目的数量 / 已归属 CVE 总数，按整个项目算的第一组数，以及学习所依据、两边都给出版本的 CVE 中有几个版本相交。下一列列出学到这条关联所依据的 CVE。

后面几列给出该组件对是怎么来的（学到的关联、为迁移坐标学到的关联、OSV 归到另一个模块的 CVE、学到的关联但 NVD 与 OSV 版本不一致、记录点名、厂商公告点名，或 [CNA 记录](#nvd-之前cna-的记录)的某种落法）、版本由谁判定，CNA 的名称、其记录写的产品名和发布日期，厂商公告点名的模块、修复改动的类（及其中该 jar 有的类、读取所依据的提交），以及上述各项标记。最后几列写明是否读不到对方模块的类，以及与 NVD 不一致时 OSV 和 CNA 给出的版本。

## 应用本身：`--product`

交付的东西本身往往就是一个产品，有自己的 CVE。公告指名的是包，应用只有作为包发布过才查得到公告；NVD 的记录又只查与组件关联上的那些产品。应用没有按产品查过时，摘要会写明：

```
application  none of the components is known to be the application itself; NVD's records about a product were looked up only for the 6 that components are linked with
             if NVD has it as a product, --product vendor:product:version checks that (binwitness products TEXT finds the name)
```

哪个是应用本身，按位置判断：含 `BOOT-INF` 或 `WEB-INF` 的、第一方 jar、以及单独交付的那一个 jar。应用就是某个组件且该组件关联到了 CPE 时不提示，交付的只有库时也不提示。同一句话也写在 `components.csv`（`vulnerabilities as a product` 列）、`binwitness.json` 的 `summary.application` 和 MCP 服务的 `overview` 里。

应用自己的坐标，只有它的包[确知是公开的](network.md#不确定是否公开的-maven-名称)才算组件：这样的包可能有公告，例如 `org.apache.activemq:activemq-web-console`。没有公开过的包不会有公告，不列为组件，写在 `binwitness.json` 的 [`applications`](output.md#binwitnessjson) 里，是 jar 的同时也在 `first_party` 里。但它仍有发现，或者没能查漏洞时，还是列为组件，因为这必须说明。它作为库放在另一个应用里时，在那边仍算组件。一个 war 里有好几个包的坐标时，看不出哪个是它自己的，全部算组件。

NVD 里它叫什么，从不按名字猜，因为重名很多。由你来指定：

```
$ binwitness products xxl
    24 records  xuxueli:xxl-job
     2 records  xuxueli:xxl-api
...
$ binwitness scan delivery.zip -o out --product xuxueli:xxl-job:2.4.0
...
product      xuxueli:xxl-job 2.4.0, named by the user: 11 of its 24 NVD records cover this version, not counted above: critical 1, high 4, medium 5, low 1
             of these: by a range without a first version 8
```

`--product` 的写法是 `厂商:产品:版本`，也可以用 CPE 2.3 名称，可以给多个。它需要 `nvd` 数据集。数据集里没有的名字会被拒绝，并列出相近的名字：查不到记录看上去会像没有漏洞。没法与记录里的版本范围比较的版本也会被拒绝，例如 `9,4,0`、`release-9.4.0`。

查到的内容自成一组，在 `binwitness.json` 的 `products` 里：不计入发现，不参与 `--fail-on`，也不写进 SBOM，因为 NVD 的范围常比实际受影响的宽。`vulnerabilities.csv` 里这些行的 `affects` 写有 `product named by the user`；[`upgrades.csv`](upgrades.md#指定的产品) 里有它的一步，目标版本以 NVD 的范围能说明的为限。每条记录都列出覆盖该版本的范围，以及要留意的地方：

| 标记 | 含义 |
|---|---|
| `no_first_version` | 范围没写起始版本，更早的版本不论是否受影响都被盖住 |
| `only_together_with_another_product` | NVD 只在与另一产品同时出现、或运行在某个平台上时才列出 |
| `disputed` | 该 CVE 有争议 |

记录同时是某个组件的发现或候选时，会写明是哪个组件（`also_of`），在 `vulnerabilities.csv` 里仍只占一行。没写版本的记录单独列出（`records_without_version`）。产品的漏洞不分析应用代码是否可达。两次扫描都指定了同一产品时，[`compare`](comparing.md) 会比较它的漏洞。

## 新 CVE 往往先出现在候选里

新 CVE 也往往先出现在候选里。CVE 带着 CPE 发布后，常常要过几周甚至几个月才有公告指名到包。

在一份约 1,100 个 jar 的交付物（2026 年 10 月下旬扫描）的候选中，复核判为对至少一个组件成立或可能成立的记录有 37 条，其中 30 条发布于 2026 年 6 月以后，36 条只有 GitHub 未审核的公告。CNA 的记录又带来 64 条 NVD 还没配 CPE 的记录，其中 47 条发布于 2026 年 10 月；经复核的 40 条中，32 条对至少一个组件成立或可能成立。

## 所用数据

不论哪种查询方式，候选都来自本地副本：`nvd` 数据集和各生态的 OSV 数据集（`binwitness db sync nvd vulns`），装了时还有 `cvelist` 记录、`spring` 公告和 `fixes`。只有判断迁移和打包方式用的 POM、其他模块 jar 的文件目录从 Maven 仓库读取，离线扫描时从缓存读。

联网扫描的发现来自在线服务，候选仍来自这些副本。副本的日期写在摘要里，也写在 `candidates.csv` 的每一行。没有这些副本时，摘要写明候选未检查，从不说没有候选。NVD 尚在等待分析的记录还没有 CPE，摘要按状态给出其数量。

## NVD 之前：CNA 的记录

CNA（给 CVE 编号的机构：Apache、GitHub、VulnCheck 等 500 多家）发布记录后，NVD 要过几天到几个月才给它配上 CPE，还有许多被无限期搁置。在此之前，只有 CNA 自己的记录。装了 `cvelist` 数据集时，binwitness 读取 CVE 项目在 [cvelistV5](https://github.com/CVEProject/cvelistV5) 中发布的这些记录，只看 OSV 没有归属给任何包的 CVE。

记录有四种落到组件上的方式，写在组件对的 `basis` 中：

| `basis` | 记录怎样落到组件上 |
|---|---|
| `cna_package` | 按它点名的包：`groupId:artifactId`，或一个 Maven 仓库地址、其路径是 OSV 或哈希索引认识的某个包的坐标。该模块的其他构建按记录点名坐标时的规则落到 |
| `cna_cpe` | 按它带的、与该包关联的 CPE，规则同上 |
| `cna_learned` | 按它的产品名，像 CPE 一样与包关联：用上面的[四个条件](#cpe-怎样与包关联)，从 OSV 已归属、且 CNA 记录只写了一个产品的 CVE 学出 |
| `advisory_direct` | 装了 `spring` 数据集时，Spring 对该 CVE 的公告点名了该模块，并给出受影响版本 |

产品名按词比较，「The Eclipse Foundation / Eclipse Jetty」和「eclipse / jetty.project」是同一个产品。该包与产品只共享一个 CVE 时，还要能从产品名读出是这个包：产品名里除 java、server、apache 之类以外的某个词，是 artifactId 里的一个词。

### 用哪条记录、以谁的版本为准

CPE 和产品名只在 NVD 还没分析这条记录时才代表包，记录自己点名了包的也不用。

NVD 已分析、但其 CPE 与该包没有关联的记录，多半说的是别的产品。2026 年 10 月若对这类记录也按产品名落，会把 Adobe Experience Manager 的 1,023 条记录落到 ACS AEM Commons 库上，把 Oracle「MySQL Connectors」的 19 条（说的是 Connector/Python）落到 Java 驱动上。

点名的包和公告点名的模块对任何记录都有效，除非 NVD 给这条记录的 CPE 与该组件有关联，这时由 NVD 的版本判定。

每个组件对只给一次，取第一种落到的方式：NVD 学到的关联、NVD 记录或厂商公告点名的模块，然后按上表顺序。

`versions_from` 写明版本由谁判定（`nvd`、`cna` 或 `advisory`），`record_from` 写明 NVD 有带 CPE 的这条记录（`nvd`），还是只有 CNA 的（`cna`），或者两边都没有、只能从 OSV 的公告得知这个 CVE（`osv`）。有 CNA 记录的候选都给出 CNA 的简称及其记录的日期（`cna`、`cna_published`、`cna_updated`）。

### 怎样读版本

版本按 CVE JSON 5 的原义读取。多个区间覆盖同一版本时，依次优先取 `unaffected`、`affected`、`unknown`。不在任何区间内的，由记录的默认状态决定：`affected` 判为受影响，但与带上界的受影响区间（含 `<` 或 `<=`）并列时不算，因为高于上界的版本，厂商没看过的可能与确认受影响的一样大；`unaffected` 判为不受影响；`unknown` 或没有默认状态时判不了。

**默认状态判为不受影响的版本，只是厂商没有列出，不等于厂商确认它安全**：CNA 通常只列自己还在维护的版本线，更早的线可能也有这个缺陷，只是没人提。判不了的记录不给出，摘要把该组件对计为未列入。**没有写任何版本受影响的记录同样不采信**：CVE-2023-22602 的记录只写了 Shiro 从 0 到 1.11.0 不受影响，而 1.11.0 正是修复版本。

git 提交区间不读。类型写 `semver`、内容却是 Maven 版本的区间（Tomcat 的 `9.0.0.M1`）按 Maven 比较；区间起点写成产品名加文字的（「Apache Ant 1.9.x」到 1.9.15），从文字给出的版本线算起。若上界用 `lessThanOrEqual`，则包含 1.9.15。

### 多一项标记

NVD 记录的各项标记照样适用，从 CNA 的描述和它点名的程序文件中读取；另加一项：

- 只在所列版本线以下（`below_listed_lines`）：记录给出了两条及以上版本线的受影响区间，而该版本只落在从最早版本起的那一段里，且所在的线比这一段上界所在的线更老。这是厂商列出了自己维护的线，顺手把更老的线一起划了进去，并没有看过：Spring 对 CVE-2026-47857 的公告列出 reactor-core 到 3.4.41，以及 3.5 和 3.8 两条线，于是 3.3.13 被标出。只有一段从最早版本起的区间的不标：那是厂商明说此前的版本全部受影响。

### 不列入的组件对

经 CPE 或产品名落到的组件对，在记录正文点名了项目的另一个模块时不列入（与 NVD 记录相同），CNA 的包名只是 artifactId 词干、把这个构建排除在外时（Bouncy Castle 写的是 `bcprov`、`bcpg`）也不列入。摘要按原因给出未列入的组件对数，并按 `basis` 和 `versions_from` 给出组件对数。
