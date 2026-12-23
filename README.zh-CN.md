# binwitness

[English](README.md) · **简体中文**

面向**实际交付物**的软件成分分析：jar、war、`docker save` 镜像、zip 包、前端构建产物和 Python 环境，不论嵌套多少层都会逐层拆开。结果中的每个组件都附带识别它的证据，报告的每一行都经得起追问。对每个有漏洞的组件，它会指出离开该包全部公告的最近已发布版本。没有任何公告归到具体包名下的 CVE 单独列出，作为待复核的[候选](#nvd-候选)。binwitness 还能为复测[对比同一交付物的两次扫描](#对比两次扫描)，用公开漏洞数据逐条核对其他扫描工具的结论，并为每一处分歧归类；[MCP 服务](#mcp-服务)让 AI 助手可以发起扫描、阅读结果。

```
$ binwitness scan release.zip -o out
walked 1 input(s): 5 distinct jars, 0 npm package entries, 0 distinct scripts
identified jars: 5 of 5
vulnerabilities: 133 distinct across 22 components
candidates: 2 NVD records not attributed to a package, for 22 components with a learned CPE
upgrade advice: upgrade 22
components   34  (maven 34; exact 5, declared 29)
jars         5 distinct: third-party 5
vulns        133 distinct: critical 12, high 73, medium 46, low 2, known exploited 2
  critical CVE-2021-44228       org.apache.logging.log4j:log4j-core 2.14.1, upgrade to 2.25.4 KEV
  critical CVE-2021-45046       org.apache.logging.log4j:log4j-core 2.14.1, upgrade to 2.25.4 KEV
  critical CVE-2015-7501        commons-collections:commons-collections 3.2.1, upgrade to 3.2.2
  critical CVE-2019-16942       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2019-16943       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2019-17531       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2019-20330       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2020-8840        com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2020-9546        com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  critical CVE-2020-9547        com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  ... 75 more, and medium 46, low 2 not listed here (vulnerabilities.csv)
reachable    of 135 finding-component pairs: potential path 0, no path found 0, not analysed 135 (100%): no application code 135
             classes, not methods; a path is not proof of exploitability, and no path found is not proof of safety (README: Reachability)
upgrades     upgrade on the same line 22; 2 advisories name a fixed version that is not published
candidates   2 NVD records not attributed to a package in the local OSV data, not counted above; leads for manual review: high 1, medium 1, disputed 1 (candidates.csv)
             looked for in 22 components whose CPE could be learned; 12 without one were not checked; NVD has given no CPE yet to 74,887 records (local nvd of 2026-10-29, osv-maven of 2026-10-28, osv-npm of 2026-10-29)
             3 component pairs, flagged for review: none; 16 pairs left out: the record names another module; 2 CPE links refused: NVD's versions never meet OSV's
licenses     permissive 34
```

示例中的 `release.zip` 装有从 Maven Central 下载的五个 jar：log4j-core 2.14.1、jackson-databind 2.9.10、commons-collections 3.2.1、mybatis 3.4.6 和 netty-all 4.1.54.Final。扫描从中识别出 34 个组件：netty-all 内含的 27 个模块，以及 shade 进 mybatis 的 ognl 和 javassist。`netty-all` 本身名下的公告都不影响 4.1.54，它的模块名下有 71 条。摘要先列最严重的发现（恶意包、已知被利用、严重、高危），全部发现见 `vulnerabilities.csv`。只影响开发依赖的发现标 `[dev only]`，排在同等级的其他发现之后；它照常计数，`--fail-on` 也照常算上它，除非加了 `--fail-on-ignore-dev`。每条都附上离开该包全部公告的最近已发布版本：jackson-databind 给的是 2.18.11，而不是修复其第一条发现的 2.9.10.1，因为此后几十条公告同样覆盖 2.9.10.1（见[升级建议](#升级建议)）。这五个 jar 都是库，没有可作为起点的应用代码，所以每条发现的[可达性](#可达性)都没有分析，摘要会写明这一点。两条候选是没有任何公告归到具体包名下的 NVD 记录；它们需要本地的 `nvd` 数据集，没装时摘要会写明候选未检查（见 [NVD 候选](#nvd-候选)）。（数字基于 2026 年 10 月的数据，会随新公告的发布而增长。）

## 为什么还要一个 SCA 工具

Trivy、Syft/Grype 和 OSV-Scanner 在识别 jar、报告漏洞方面都做得很好。binwitness 面向的是另一种角色：接收别人的交付物、并要为检查结果签字负责的审查者。

- **只认证据，不靠猜测**。一个组件被识别出来，要么因为文件与某个已发布构件逐字节相同（`exact`），要么因为其中每个条目都与已发布构件逐条对上（`content`），要么因为构件自己声明了坐标（`declared`）。从不由文件名推断坐标。其余一律列为未识别，并附上它携带的线索。
- **区分重新打包与被修改**。fat jar 构建常把依赖重新压缩：删掉目录条目、改写 manifest、时间戳也变了。文件哈希因此对不上，但代码并没有变。binwitness 读取已发布 jar 的中央目录（用 Range 请求只取文件末尾几 KB），逐条比较每个条目的 CRC-32 和大小。只有 manifest、jar 索引、签名或 `META-INF/maven` 下的 Maven 构建元数据不同的，判为 `repackaged`；类或资源文件不同的，判为 `differs`，并列出改动、新增和缺少的条目。打在另一个 jar 里、而外层 jar 与其发布件完全相同的，判为 `inside-published`：那是上游自己放进去的。
- **拆开捆绑在一起的代码**。fat jar（`BOOT-INF/lib`、`WEB-INF/lib`）、shade 过的 jar（内嵌 `pom.properties`）以及 `netty-all` 这类合集构件，都会展开成各自的模块。漏洞公告登记在模块名下，只按 `netty-all` 自己的名字查会全部漏掉。
- **能核对其他扫描工具的结论**。`binwitness crosscheck` 读入另一个工具的结果，对其中 binwitness 没有复现的每条发现，到 GitHub 已审核的漏洞库里查原始公告，再归入以下一类：确属漏报、属于同一项目的另一个模块、属于另一个包、版本不在受影响范围内、上游登记时未指明任何包。按产品名（CPE）匹配的工具会把一条公告挂到同一产品的所有模块上，这个命令能看出一份报告里有多少是这类噪声。
- **未归属的 CVE 是线索，不是发现**。有些 CVE 始终没有归到任何包名下：GitHub 没审核，或者根本没有记录，NVD 只按产品（CPE）描述它们。binwitness 从 OSV 已归属到某个包的那些 CVE 学出哪个 CPE 代表这个包，从不按名称猜，再把 NVD 中该 CPE 的其他记录列为[候选](#nvd-候选)；记录点名了模块的，只落在该模块上。NVD 还没给记录配 CPE 之前，按同样的方式读 CNA 自己发布的记录（[cvelist](#nvd-之前cna-的记录)）。候选与发现分开，不计入发现及其计数。
- **升级目标经过核实，不照抄公告**。公告里的「修复版本」只是某一个缺陷的首个修复。binwitness 读取该包的全部公告和实际发布过的版本，给出离开所有公告的最近版本。公告写了、但从未发布的修复版本会如实列出，从不作为建议。
- **可达性是证据，不是过滤器**。对 Java，每条发现都注明应用自己的类能否到达修复改动的类或公告点名的类，附上调用链和每一步的证据（字节码，或类名），没分析的写明原因。不因此删除、降级任何发现，也不从计数里扣除；「未发现路径」从不表述为「不可利用」。见[可达性](#可达性)。
- **结果注明数据时效**。每个响应都连同获取时间一起缓存，结果中记录每个数据源用到的最旧和最新数据。`--offline` 可以在不联网的机器上用缓存重放一次扫描。
- **联网、本地，或两者结合**。漏洞库和 Maven Central 的哈希索引可以保存在本地并增量更新，这样识别 jar、匹配漏洞时不必向外发送任何内容。保留多少由你决定，见[本地数据集](#本地数据集)。
- **零依赖**。只用 Python 标准库（3.10+）。可选的 MCP 服务需要 MCP SDK。

## 安装

```
pipx install binwitness
# 带 MCP 服务
pipx install "binwitness[mcp]"
# 或者安装最新提交
pipx install git+https://github.com/Wushangyin/binwitness
# 或者在克隆下来的目录里
pip install .
```

打开 rar 和 7z 压缩包需要 `PATH` 中有 `unrar`、`7z` 或 `bsdtar`，也可以用 `--unpacker` 指定。Java EE 资源适配器（`.rar`）实为 zip，不需要这些工具。

## 扫描

```
binwitness scan INPUT... -o OUTDIR [options]
```

输入名和发现位置共用能区分各输入的最短尾部路径，例如 `a/app.war`、`b/app.war`。`.` 用当前目录名表示。ZIP 条目路径在各平台上都使用 `/`。

| 选项 | 作用 |
|---|---|
| `--first-party-group com.acme` | 自有代码的 Maven groupId 前缀，按点号分隔的整段匹配，可重复。`io.net` 和 `io.net.` 都匹配 `io.net` 与 `io.net.app`，不匹配 `io.netty`。不做查询，单独列出。 |
| `--first-party-jar acme-` | 自有代码的 jar 文件名前缀，可重复。同一 jar 的任一文件名匹配即可。 |
| `--first-party-npm @acme/` | 自有 npm 包的名称前缀，可重复。 |
| `--exclude GLOB` | 跳过某些位置，例如用 `*!/<registry/unrelated:*>` 跳过多镜像 tar 包中的某一个镜像。整个目录下的文件都会被该模式跳过时（`*/target/*`），这个目录根本不进入 |
| `--class-search` | 识别不带坐标的重新构建 jar（见下文）。每个这样的 jar 会向 Maven Central 发送一个类名，并查询其名称提示的坐标 |
| `--maven-repo URL` | 另一个发布了 Maven Central 没有的版本的 Maven 仓库：里程碑仓库、厂商或贵公司自己的仓库。在中央仓之后按给出的顺序查询校验和、jar 目录和 POM 许可证。可重复 |
| `--no-js` / `--no-licenses` / `--no-vulns` | 不查询随项目拷入的 JavaScript 文件 / 许可证 / 漏洞 |
| `--no-upgrades` | 不计算[升级建议](#升级建议)（省掉每个有漏洞的包的公告查询和版本列表查询） |
| `--no-reachability` | 不搜索发现的[可达性](#可达性)：每一对 Java 的都标 `not_analysed`（`turned_off`），不解析类文件，不取修复提交 |
| `--keep-code` | 在扫描结果旁写出本地代码库（`<out>/code/`），保存类文件、应用配置资源、索引和确定性脱敏映射（`names.json`），供 MCP 后续查代码（不能与 `--no-reachability` 同用） |
| `--fail-on high` | 发现该等级及以上的问题时以状态码 3 退出；没有发现、但扫描未能查全（查询失败或离线查不到）或什么都没找到时以状态码 4 退出（用于 CI） |
| `--fail-on-ignore-dev` | 配合 `--fail-on`：只影响开发依赖的发现不计入。它们仍留在所有输出里，并标明。恶意包不论在哪都计入，因为它在安装时就会运行。范围不明的依赖照常计入 |
| `--unpacker PROGRAM` | 指定 rar/7z 解压程序（`unrar`、`7z` 或 `bsdtar`），默认用 `PATH` 中找到的第一个 |
| `--lookup auto\|local\|online` | 由谁回答查询，见[本地数据集](#本地数据集)。默认 `auto` |
| `--maven-mirror URL` | 从 Maven Central 的镜像获取中央仓文件（校验和、POM、jar 目录），适合离 Maven Central 较远的机器。哈希搜索和 deps.dev 仍访问各自的主机。镜像必须原样提供中央仓的文件并支持 `Range`，否则会下载整个 jar。结果会注明所用镜像（`options.mirrors`、`data_sources.online`） |
| `--offline` / `--max-age H` | 不联网，只用本地数据集和响应缓存 / 联网获取的漏洞数据超过 H 小时（默认 12）就重新获取 |
| `--workers N` | 并行查询数（默认 16）。Maven Central 搜索最多同时两个 |
| `--cache-dir DIR` / `--db-dir DIR` | 响应缓存（默认 `~/.cache/binwitness`，或 `$BINWITNESS_CACHE`）/ 本地数据集（见[本地数据集](#本地数据集)） |

选择 `pom.properties` 时，会用同一 jar 的所有文件名比对，去掉扩展名后应为 `artifactId-version` 或 `artifactId-version-classifier`。多个声明匹配时，取 artifactId 最长的那个，artifactId 相同时优先取更长的版本号。`--first-party-jar` 选中的 jar 只有一份声明，且文件名和自有 groupId 都对不上时，这份声明归入内嵌组件，jar 自身的坐标留空。

检查的内容：

| 交付物中的内容 | 识别方式 |
|---|---|
| 任何 `.jar`，以及同样打包的插件和库（`.hpi`、`.jpi`、`.aar`、`.nar`、`.kar`、资源适配器 `.rar`），无论在顶层还是嵌在 fat jar、war、ear、zip、tar、镜像里 | 按 SHA-1 查本地哈希索引（已安装时）；索引中没有的，依次查 deps.dev、Maven Central 搜索。都查不到时，读 jar 自带的 `META-INF/maven/**/pom.properties`，先在 Maven Central、再在 `--maven-repo` 仓库中与该坐标下的发布件比对：发布的校验和一致判 `exact`，条目一致判 `content`。只有 `.sha1` 回答中含有 40 位十六进制摘要时才比对，支持 BSD 格式。 |
| 含多份 `pom.properties`、且都与文件名不对应的 jar（改过名，又 shade 了其他库） | 逐个拿声明的构件与该 jar 逐条比对，manifest 中提到的优先；发布件条目全部对上的那个就是这个 jar（`content`），其余视为包含在其中 |
| 同一交付物中已识别 jar 的改名或重新压缩副本 | 除 manifest、索引、签名和 Maven 构建元数据外，每个条目的 CRC-32 和大小都与已识别的 jar 相同：判 `content`，不发任何请求。副本唯一的 `pom.properties` 与文件名对不上、又没能与发布件比对的（属于打进去的库，离线读取时），同样按此认定，除非那个已识别的 jar 正是它声明的构件的另一个版本。副本的条目同时对上多个不同组件的（只改了版本号的几次发布），保持未识别，并在 `same_content_as` 中列出这些组件 |
| 以上都不满足的 jar（Gradle 构建、改名并重新压缩的），开启 `--class-search` 时 | 候选依次来自三处：取 jar 主包下的一个类到 Maven Central 搜索，并按 manifest 或文件名提示的版本缩小范围；文件名和 manifest 提示的构件名，配上该包名以及同族已识别 jar 的 groupId（`spring-core` 旁边的 `spring-jcl`）；开启 `--maven-repo` 时，再取中央仓搜索为该类列出的构件，按提示的版本查。只接受发布件条目与该 jar 对上的候选（`content`），提示本身从不直接采信。 |
| shade 过的 jar | jar 里多出的 `pom.properties` 成为包含在该 jar 中的组件（`contained_in`）。jar 唯一的 `pom.properties` 在以下情况下也这样处理：jar 的名字没有提到它，并且该构件的发布条目大半缺失（guice 只带有 cglib 的），或 jar 自有的条目比该构件还多（把整个压缩库打进去的数据库驱动） |
| `netty-all` 这类合集构件 | `META-INF/io.netty.versions.properties` 中的模块清单 |
| `package-lock.json`（v1-v3）、`yarn.lock`（classic 和 berry）、`pnpm-lock.yaml` | 锁文件列出的包；锁文件记录了 dev/runtime 范围的，一并保留（npm、pnpm 有，yarn 没有）。pnpm 9 起不再逐包写明范围，改为从各 importer 的依赖一路推出；pnpm 为运行自身而安装的包算 dev。别名（`name@npm:other@1.0.0`）按实际安装的包命名。`node_modules` 里只认 npm 自己的 `node_modules/.package-lock.json`：各个包随发布带的锁文件从未被安装 |
| `node_modules/**/package.json` | 已安装的包。范围由它所属项目的锁文件说明：与那个 `node_modules` 同目录的，或者在上层、且根 `package.json` 把该目录列为工作区的。没有列出它的锁文件时，范围不明 |
| `requirements*.txt`、`*requirements.txt` 和 `requirements/*.txt` | 写死版本（`==`）的依赖，范围不明。没写死版本的，在警告里计数，并列入 `unpinned_requirements`：装的是哪个版本无从得知，所以不当作组件。用 `-r` 或 `-c` 引入、但不在输入里或文件名不符合以上写法的文件，在警告里点名 |
| `poetry.lock`、`uv.lock`、`pdm.lock`、`Pipfile.lock`、`pylock.toml`（含 `pylock.<名字>.toml`） | 列出的包；文件能说明 dev/runtime 范围的，一并保留（Pipenv 的 `default` 和 `develop`、pdm 的 `dev` 组；Poetry 除 `main` 外的组都算 dev，这是 Poetry 对依赖组的定义，名叫 `prod` 的组也不例外；uv 则看项目的依赖和 extras 通向哪些包，算 runtime，只有依赖组通向的算 dev）。来自代码仓库、文件夹或 URL 的包不列：包仓库里同名的是另一个包。除 `Pipfile.lock` 外都是 TOML，需要 Python 3.11 以上或装了 `tomli`；两样都没有时，警告里写明该文件没读 |
| `*.dist-info/METADATA`、`site-packages` 或 `dist-packages` 里的 `*.egg-info`，以及 `.whl` 文件 | 目录或镜像里已安装的 Python 包，范围由与其环境同目录或在环境内的锁文件说明（`app/.venv` 看 `app/poetry.lock`），没有则不明。Python 自带的 `ensurepip` 里有 pip 和 setuptools 的 wheel，也会列出：只有换新版 Python 才会变。Linux 发行版装在 `/usr/lib` 下的不报告，只在警告里计数：发行版给它们打补丁时不改版本号，而公告是按版本号判断的 |
| `node_modules` 以外随项目拷入的 `.js` 文件 | 与某个 npm 发布版中的文件逐字节相同（jsDelivr）。哈希索引可能返回 npm 发布版或 GitHub 标签。遇到标签时，先核对对应 npm 发布版中的文件。同一个文件出现在多个版本里时，哈希索引也只报其中一个版本，所以只有前后相邻的版本里没有这个文件，或者交付物里的锁文件、`package.json` 声明的版本恰好含有这个文件时，才采用这个版本。否则把文件和查到含有它的版本列入 `scripts_without_version`，不生成组件，也不挂漏洞。文件头注释写明了发布版本、但找不到相同文件的，判 `declared`。构建配置（`*.config.js`、`.eslintrc.js`）以及 `src/`、`scripts/`、`tests/` 下的普通源码（不在资源或库目录里，没有许可证注释、UMD 包装，也未压缩）属于项目自己，不查询（`project_scripts`）。查不到的文件中，打包工具产物（webpack、Vite、Parcel 的 chunk）列入 `bundled_scripts`，其余列入 `unmatched_scripts`。 |
| 扩展名看不出格式的文件（`app.bin`、`plugin.dat`） | 看文件头：自带类文件的 zip 按 jar 检查；其他 zip、tar（含 gzip 或 xz 压缩的）、rar 和 7z 压缩包会被打开 |

容器镜像：支持 `docker save` 的 tar 包和 OCI 镜像布局（打成 tar 或解开成目录均可），多平台镜像的每个平台分别检查。按顺序叠加各层，包括 whiteout 删除标记，所以只检查最终镜像中存在的文件。属于 JDK/JRE 安装目录（`bin/java` 或 `lib/modules` 旁边有 `release` 文件的目录）的 jar 会跳过并计数。

目录输入会跟随其中的符号链接；指回已遍历目录的链接不会重复进入。大于 16 MB 的条目先写入临时文件再读取，不整个放进内存；解压后膨胀一百倍以上的条目视为解压炸弹跳过。所有被跳过的内容（失效的链接、读不了的压缩包、解压炸弹、压缩包内的链接）都会列在警告中。构建缓存会跳过，并列入 `skipped_build_caches`：带 `CACHEDIR.TAG` 标记的目录（Cargo 的 `target/`）、`.next/cache`、`node_modules/.cache`、`.angular/cache`、`.parcel-cache` 等。binwitness 不读取的依赖文件（`go.mod`、`Cargo.toml`、`Gemfile`、`composer.json` 等，以及旁边没有锁文件或 requirements 文件的 `pyproject.toml`、`setup.py`、`Pipfile`）会在警告和 `not_covered` 中点名，免得把不含这些依赖的结果当成没有问题。

同一个文件有时以多个坐标发布：项目改过 groupId（`com.oracle.ojdbc` 与 `com.oracle.database.jdbc`）、别人重新发布的副本、某个 jar 没有变化的新版本。组件名按以下次序取第一个：jar 自带 `pom.properties` 中的坐标，与文件名相符的坐标，jar 内的包位于其 groupId 之下的坐标，哈希索引里版本更多的构件（即一直在发版的那条线；仅在装了索引时），最后按字母序。哈希索引每个文件只记一个坐标，记的常常是重新发布的副本（NetBeans 模块里的 commons-io、旧 `bouncycastle` groupId 下的 Bouncy Castle 1.38），原件的那个版本下就没有文件。这时由 jar 的 `pom.properties` 指出原件，除非它写的就是索引中的那个构件、只是版本不同（`7.4.1` 对 `7.4.1.jre8`，或快照版本）。没有的话，由文件名（`bcprov-jdk14-1.38.jar`）指出，条件是索引认识这个构件、其下没有该版本的文件，且该版本的编号方式与这个构件的已发布版本相同；发布这个构件的 groupId 有多个时，依次取 jar 内的包位于其下的、该版本前后都有发布版本的、索引所记的、发布版本更多的。索引所记的坐标同样与文件名相符时（`one.gfw:activation` 下的 `activation-1.1.1.jar`），只有它是包名之外的一次性转发才让位：索引所记的 groupId 下这个构件没有别的版本、jar 内的包也不在它之下，而包所在的 groupId（`javax.activation`）发布过更早的版本、其下又没有这个版本的文件。改了 groupId 的项目会在新 groupId 下继续发版，所以不让位；包所在的 groupId 起步更晚的也不让位（`dom4j:dom4j` 1.6.1，而不是 `org.dom4j`）。内容同时对上同一版本几个副本的 jar，取打包差异最少的那个命名：是原件，而不是 `org.lucee` 重新发布的 `commons-collections`。其余坐标随文件列出（`also_published_as`），登记在其中任何一个坐标下的漏洞公告都计入该组件，并注明公告针对的是哪个坐标。

### 输出

| 文件 | 内容 |
|---|---|
| `binwitness.json` | 全部信息：组件及其证据、位置、文件哈希、与发布件的比对、同一文件的其他坐标、许可证、漏洞及每个受影响组件的[可达性](#可达性)、升级建议；自有文件和未识别文件；警告；各数据源及获取时间 |
| `sbom.cdx.json` | CycloneDX 1.5 SBOM，含漏洞、识别证据、出现位置和[依赖关系图](#依赖关系图)。同一组件出现在几个不同文件里的，每个文件一条，各带哈希；自有 jar 和未识别 jar 作为 `file` 组件列出，带哈希。可识别的 SPDX 表达式写入 `expression`，其他声明的原文保存在 `license.name` 中。按名称识别出的许可证有 SPDX 编号时，写入 `license.id`。`metadata.component` 描述被扫描的对象。漏洞的可达性写成 `binwitness:reachability` 属性，而不是 VEX 的 `analysis`：「未发现路径」不等于「不受影响」 |
| `sbom.spdx.json` | SPDX 2.3 SBOM，包与 CycloneDX 相同：每个输入、每个文件一个，各带校验和、purl 和声明的许可证。`CONTAINS` 按各自的发现位置给出（war 里的 jar、shade 进某个 jar 的库），`DEPENDS_ON` 即依赖关系图。漏洞写成受影响包上指向 OSV 的 `SECURITY` 引用。保留声明中明确写出的 GPL、LGPL 和 AGPL 的 `-only`、`-or-later` 编号及可识别的 `WITH` 例外。无法识别的声明用 `LicenseRef-` 保留原文 |
| `components.csv`、`vulnerabilities.csv` | 同样的内容，表格形式，UTF-8 带字节顺序标记，Excel 打开非 ASCII 路径不会乱码。`components.csv` 的最后三列是升级建议、发布族和 [npm 包由谁带入](#npm-包由谁带入)；发布族成员的升级建议写族的目标，自己单独升级的目标放在括号里。`vulnerabilities.csv` 的最后两列是每个受影响组件的可达性（一行写完），以及该发现是否只影响开发依赖。会被表格软件当成公式执行的单元格（如文件名以 `=` 开头）前面加一个撇号 |
| `candidates.csv` | [NVD 候选](#nvd-候选)，每条记录、每个组件一行。没有查候选时，只有一行写明原因 |

查询失败时（服务宕机，或 `--offline` 时缓存里没有），或锁文件读不出来时，摘要中会有一行 `INCOMPLETE` 说明哪些没查，`binwitness.json` 的 `summary.incomplete` 给出计数，没查漏洞的组件标有 `vulnerabilities_checked: false`。这些组件漏洞为零的意思是「没查」，不是「没有」。本地 OSV 副本里有记录没读出影响在用的版本、却把受影响版本写成读不了的形式（版本不是文本、范围缺少事件或缺少 `introduced` 事件、该包的条目既没列版本也没给版本范围）时也一样：读不出它不影响这个版本，该包算作没查。OSV 重复返回翻页令牌时，扫描保留已读到的发现，并标记查询不完整。升级建议需要读全该包公告的所有页面。

严重等级优先取公告自己给出的等级（GitHub 的评级），没有时按 CVSS v3 向量计算。来自 OpenSSF 恶意包数据源的记录按严重（critical）计。发现按 CVE 合并，同一漏洞的 GHSA 与 CVE 只计一次。合并进来的记录只要有一条来自恶意包数据源，发现的 `malicious` 就为真；`affects` 下每个组件另有自己的 `malicious`，升级建议和摘要按它判断，只是与恶意包共用同一 CVE 的包不会被当作恶意包。每条发现都列出各组件的修复版本；已列入 CISA 已知被利用漏洞目录（KEV）的，注明列入日期。

许可证优先从构件本身取：内嵌的 `pom.xml`、`Bundle-License` 头或 LICENSE 文件。LICENSE 会完整读取，以免漏看附在 GPL 正文之后的例外条款。构件本身没有时，依次查 deps.dev 和已发布的 POM（包括其父 POM）。许可证分为以下几类：`permissive`、`weak-copyleft`、`copyleft-with-exception`、`strong-copyleft`、`source-available`、`unknown`。许可证名称写成 SPDX 编号，并带上原文写明的版本（`The Apache Software License, Version 2.0` 写作 `Apache-2.0`，`New BSD License` 写作 `BSD-3-Clause`）。原文没说明版本或变体的，例如单写一个 `BSD`，保持原样。GPL 原文既没写「only」也没写「or later」的，沿用 SPDX 的旧编号（`GPL-2.0`、`GPL-2.0-with-classpath-exception`），不替原文多说什么。

### 依赖关系图

每个 jar 的依赖取自它自带的 POM（`META-INF/maven/.../pom.xml`）所声明的依赖。不带 POM 的 jar（如 Gradle 构建的），只要文件与已发布的一致，就取随它发布的 POM。声明的依赖连到与声明方一起交付的 jar：同在最内层的归档里（war、发行版 zip）、同在一个容器镜像或同一个被扫描的目录里，或者装在声明方内部（Spring Boot jar 的 `BOOT-INF/lib`）。按 groupId 和 artifactId 匹配，不比较版本，因为交付的版本就是构建选定的版本。test 范围的依赖不算；provided 和 optional 的依赖，交付物里实际带了就算。

`binwitness.json` 中，每个组件、每个自有 jar 和未识别 jar 上的 `depends_on` 列出它依赖的对象，用 purl 表示（没有 purl 的 jar 写作 `file:<sha1>`）。`[]` 表示它的依赖一个都没随交付，`null` 表示不知道它依赖什么。`summary.dependencies` 统计各依赖取自何处。两份 SBOM 带的是同一张图：CycloneDX 的 `dependencies`，SPDX 的 `DEPENDS_ON`。不知道依赖的 jar 在图中没有条目；每个输入依赖于其中没有被其他 jar 依赖的那些 jar。

### npm 包由谁带入

有漏洞的 npm 包多数不是项目自己的依赖，而是依赖的依赖，要改的版本在别人手里。对每个有发现的 npm 包，binwitness 从锁文件里读出谁要求它、要求的范围是什么，以及从项目自己的依赖经过哪条路走到它：

```
  high     CVE-2022-24999       qs 6.7.0, upgrade to 6.16.1, brought in by express@4.17.1
```

`binwitness.json` 里组件的 `introduced_by` 每个锁文件一项：`direct`（项目自己是否直接要求它，文件里看不出来时为 `null`）、`required_by`（要求它的每个包及其声明的范围，`package: null` 表示项目自己）、`paths`（从每个能走到它的项目依赖出发的一条最短路径，运行时依赖在前，最多十条，总数见 `paths_total`）。升级建议据此说明目标版本能不能装上：

| 注意事项 | 含义 |
|---|---|
| `within-ranges` | 要求它的各方都接受目标版本，而且找到的每一份都来自锁文件：更新锁文件即可（`npm update qs`） |
| `held-by-range` | 有一方声明的范围不含目标版本，文中写明是谁：升级那一方，或用 `overrides`、`resolutions` 固定目标版本。卡住它的就是项目自己的 `overrides` 或 `resolutions` 时，文中写明 |
| `embedded-in-host` | 这一份装在另一个包的发布包里（`npm` 自己的依赖就是这样）：只有那个包发新版才会变 |

npm 第 2、3 版锁文件、pnpm 的和 yarn 2 以后的都写明了项目自己要求什么；npm 第 1 版和 yarn 1 的要读旁边的 `package.json` 以及它列出的各工作区的。没有 `package.json` 时仍给出 `required_by`。项目用 `overrides`（npm）或 `resolutions`（yarn）给某个包定的版本只写在根 `package.json` 里，读到时列在该项的 `overrides` 中。pnpm 不记录各包声明的范围，所以隔着别的包的，两条范围注意事项都不给。中间那个包的新版本是否接受目标版本，不去查。

### NVD 候选

发现是指名到组件所属包的公告。有些 CVE 始终没有这样的公告：GitHub 没审核，或者根本没有记录，NVD 只按产品描述它，即一个 CPE（`vendor:product`）加一个版本范围。当 OSV 归到某个包名下的 CVE 显示出某个 CPE 时，binwitness 就把这个包与该 CPE 关联起来，再把 NVD 中该 CPE 覆盖组件版本的其他记录列为候选。开头的示例里，34 个组件中有 22 个学到了 CPE，出来两条记录：

- CVE-2023-35116，在 jackson-databind 2.9.10 上，经由 CPE `fasterxml:jackson-databind`。该包带 CPE 的 77 个 CVE 全部带有它。NVD 把这条记录标为有争议：厂商不承认它是漏洞。
- CVE-2026-62380，经由 `netty:netty`（NVD 给 netty 所有模块用的同一个 CPE）。记录正文点名了模块 `io.netty:netty-codec-socks`，所以 netty 的其他 16 个模块不列入。它留在 netty-all 上，因为 netty-all 的 jar 里有记录点名的两个类；并按点名落到 netty-all 内含的 netty-codec-socks 上：这个模块自己没有任何 CVE 可以用来学 CPE。

一个 CPE 要同时满足以下几条才与包关联：

1. 在该包带 CPE 的 CVE 中至少占 30%，且数量至少是该包最常见 CPE 的一半（同一产品可能有好几个名字）；
2. 在 OSV 归到任意包名下的该 CPE 的 CVE 中，至少一半属于该包所在的项目或其子项目（Maven 取 groupId 的前三段，`org.apache.tomcat.embed` 因而算作 Tomcat 的；npm 取 scope）：捆绑了多个库的产品会收集许多项目的 CVE；
3. 在该项目带 CPE 的 CVE 中至少占四分之一；
4. 在该包带此 CPE、且两边都给出版本的 CVE 中，至少一半的 NVD 对该 CPE 给出的版本与 OSV 在同一生态下对该包给出的版本相交。相交指修复版本相同，或某一方写出的版本（范围边界、列出的版本）同时落在两边的范围内。捆绑该包的产品按自己的版本号发版（10.x 的套件里装着 2.x 的库），该包没有哪个版本落在其中。摘要给出因此被拒的关联数。

从不拿包名去比产品名。没有这类历史的包不出候选，摘要把它计为未检查。只从一个 CVE 学到的关联标为「只依据一个 CVE」，是最弱的一种。

迁到新坐标的构件是同一个库换了坐标继续发布，为其中一方学到的 CPE 对双方都成立。例如 `com.mysql:mysql-connector-j` 自己的 CVE 太少学不出 CPE，而它接替的 `mysql:mysql-connector-java` 有很多。迁移只写在旧坐标最后一版的 POM 里（`<distributionManagement><relocation>`），而那一版没有 jar。对于 OSV 有公告的某个包，若它与组件 artifactId 相同而 groupId 不同，或 artifactId 只差最后一个词写到多长（`-j`、`-java`），并且它有组件没有的 CPE，binwitness 就读这份 POM；反方向时读组件自己的。这样得到的组件对，落到方式是「为迁移坐标学到的关联」：`learned_for` 写关联是为哪个包学到的，`relocated_by` 写哪份 POM 声明了迁移。读不到的 POM 由摘要计数；离线扫描中，就是缓存里没有的那些。

以下记录不列入：NVD 已驳回（Rejected）的；任何一个已安装的 OSV 数据集把该 CVE 归到某个包名下的（含已撤回的公告；归到组件所在项目的另一个模块时见下文）；本次扫描已经报告的，不论用的是它自己的编号还是别名；CPE 属于其他语言运行时的（Maven 包上的 `target_sw` 为 `node.js` 之类）。NVD 标为有争议的记录保留并标出。NVD 只在与另一产品（平台）同时出现时才列出的 CPE，标为有条件，包括在同一节点内要求两者同时出现的情况。多条匹配覆盖同一版本时，先选无条件的，再优先选有明确起点的。

OSV 常常只把一个 CVE 归到项目的另一个坐标下：整个发行版，即没有 jar 的 POM 或分发包（`org.apache.tomcat:tomcat`）；或者缺陷所在的模块，而交付件里是把它打包在内的另一个 jar（`tomcat-embed-core` 里有 `tomcat-catalina` 的类）。这样的 CVE 经组件已关联的 CPE，或在 NVD 尚未分析时经 CNA 记录自带的 CPE，落到同一项目（groupId 前三段相同）的 Maven 组件上，条件是 OSV 对那个坐标的公告列出了组件的版本。OSV 把它归到组件自身模块的某个构建时则不落：那是 OSV 对它的判断。那个坐标在该版本有没有 jar，先看哈希索引；索引里没有该版本时（索引每个文件只记一个坐标，别处重新发布过的版本在原坐标下就没有文件），读该版本 POM 的 `<packaging>`；`local` 扫描只读缓存。

- 有 jar（`sibling: aggregate`）：只有组件的 jar 含有那个模块自身的类时才成对：其中该 CVE 修复改动的类；没有这项依据时，其中记录点名的类；再没有时，其中至少一半。那个模块的类取自交付件里它的 jar，或用范围请求读取的已发布 jar 的文件目录。记录点名、但那个模块里没有的类不作依据：netty-codec 里就有 netty-codec-mqtt 的缺陷所经过的基类。记录点名的类是那个模块的、而组件 jar 里一个也没有时，jar 与那个模块共有的修复类也不作依据：一次发版的提交可能同时修十几个缺陷。
- 没有 jar（`sibling: umbrella`）：该 CVE 在这个版本只落到项目的一个模块上：记录或厂商公告点名的那个；没有点名时，含有修复改动的类的那个，一个也不含时，含有记录点名的类的那个（引用的提交可能只修了记录点名的几个解析器之一）；再没有时，项目的主模块，即 OSV 归属 CVE 最多的那个。最后这种情况会标出：记录未指明模块（`sibling_module_undetermined`）。已知修复改动的类、或记录点名的类（记录写出的 Java 源文件如 `UserController.java` 也算）不在主模块的 jar 里时，不落到主模块：缺陷在交付件没有的模块里（`sibling_classes_not_in_jar`）。修复提交属于项目的另一条代码线、jar 里根本没有它的包时（Netty 3 的 `org.jboss.netty` 之于 `io.netty`），不作依据。OSV 同时把该 CVE 归给了某个有 jar 的模块时（`tomcat` 之外还有 `tomcat-embed-core`），或扫描结果已把它列为该项目同一版本某个模块的漏洞时（联网查询可能知道本地库没有的归属），缺陷由那个模块定位，不走这一条。

这类组件对的 `basis` 为 `sibling`，并写明 OSV 把该 CVE 归在哪些坐标下（`attributed_to`）、哪一种（`sibling`）、依据什么（`sibling_evidence`：`fixed_classes`、`named_classes`、`listing`、`modules_named` 或 `main_module`），版本取 OSV 对那个坐标给出的（`versions_from` 为 `osv`）。没有成对的，在摘要的 `pairs_left_out` 和一条警告里计数：jar 里没有那个模块的代码（`sibling_classes_not_in_jar`），读不到它的 POM 或目录（`sibling_not_read`；离线时警告写明联网扫描能判定其中多少对），无从判断（`sibling_not_told`：没有发布 POM，或组件自己的条目未知），或该 CVE 落到了另一个模块上（`sibling_on_another_module`）。`siblings_not_read` 计读不到的 POM 和目录数。

组件对在不只靠学到的关联站得住时，标为 `corroborated`（佐证）。须同时满足：

1. 有记录写明受影响版本从哪里开始，且起点与组件在同一条主版本线上：NVD 的范围、该组件对版本所出自的公告，或者 CNA 自己的记录（整条记录只讲一个产品时；NVD 常把 CNA 分线列出的范围并成一段，如 `8.5.0` 到 `9.0.121`）。下界敞开的范围盖住了旧版本，却没有谁明说过它受影响；
2. 没有任何指向别处的迹象：记录未被争议，组件对不是「须与其他产品同用」，也不带下文的任何标记；
3. 以下之一把缺陷落到这个 jar 上，`corroborated_by` 写明是哪一种：
   - `fixed_classes`：组件的 jar 里有记录所引修复提交改动的类（NVD 标为补丁的提交，NVD 尚未分析时取 CNA 记录引用的提交），且关联不只靠一个 CVE。`sibling` 组件对要求是 OSV 所指那个模块自己的类，记录引用的任何提交都算：OSV 收录的公告已经把这个 CVE 落在该项目上；
   - `vendor_advisory`：厂商自己的公告点名的就是这个模块，且未发现 jar 里缺少修复所改的类。

七份交付物的候选（3,627 个组件对）中，407 对有佐证，371 对凭修复所改的类，36 对凭厂商公告。其中 292 对在 `tomcat-embed-core` 上，涉及 37 个 Tomcat CVE：2026 年还没有已审核公告指名到包的，以及 OSV 记在 `tomcat-catalina`、`tomcat-coyote` 名下的旧 CVE，版本取记录所列，类取其提交所改。这些交付物里的 Tomcat 版本，Apache 列出的 CVE 有 56% 报为漏洞，报为漏洞或有佐证候选的合计 93%。有佐证的组件对仍是候选，不计入漏洞数：没有已审核公告指名这个包，也不比较类的成员，所以修复改动的代码在旧版本里尚不存在时看起来一样。`summary.candidates` 给出计数（`corroborated`、`pairs_corroborated`、`pairs_corroborated_by`），`candidates.csv` 有对应的列。

记录正文点名了什么，也会读出来。正文点名了该包所在项目的 Maven 模块时，无论用的是坐标（`groupId:artifactId`）还是带构建后缀的 artifactId（`bcpkix-fips`、`bcpkix-jdk18on`），候选都只落在这些模块上，扫描里是它的哪个构建都算：这些模块即使学不到 CPE 也会落到，项目的其他模块则不列入，除非其 jar 里有记录点名的类（合集 jar）。只点了构建名的，按 OSV 和手边 jar 所知的该模块 groupId 定位，装了哈希索引时也查它；定位不了的不予理会。包名以所点模块名开头的照样算（`bc-fips` 是 FIPS 版的 provider，对应 `bcprov`），拿不准时宁留不删。只点了不带构建后缀的 artifactId（如 `camel-http`）不据此剔除任何组件对：这类记录点的常常是漏洞的触发路径，缺陷本身在共享模块里。摘要给出因此不列入的组件对数。另有五项只做标记，不据此取舍：

- 与发现同一缺陷：记录引用了该组件某条发现的 CVE，或那条发现的记录引用了这条候选（同一缺陷复制到别的产品里会另编一个 CVE）；
- 只点名其他语言：记录点名的是其他语言的绑定（Go 客户端、C 库），没有点名该包自己语言的。在绑定列表里（「go bindings」「nodejs and D lang bindings」），语言名不论大小写都算，JavaScript 也算；在别处，JavaScript 在 Java 库的记录里太常见，说明不了什么。Java ME 算其他语言；
- 点名的类不在此 jar 中：记录点名了类（`org.example.Foo`，或由三个及以上单词组成的名字，如 `UrlFilenameViewController`），而该 jar 一个都没有。比对不分大小写，重定位（shade）后的副本也算。jar 里有其中任何一个类时，其余的不再列出：记录常常在有缺陷的类旁边顺带点名 JDK 或应用自己的类，`java.*` 下的类也从不算缺失。两个单词的名字只有在本次扫描的某个 jar 里确有同名类时才算类名，而且只有记录点名了它的成员（`HTTP2Flusher.terminated`）或修复改动了它时，缺了才算缺失：`BigInteger` 是 JDK 的。shade 进另一个 jar 的库（netty-all 里的 netty-codec-mqtt），按包目录归属类。目录路径中的各段包含 artifactId 的全部单词时（如 `io/netty/handler/codec/mqtt`），该目录及子包的类都归该库。多级匹配时取最深一级。jar 里没有哪个库能这样单独认领的类，可能属于其中任何一个，对哪个库都不算缺失。类缺失也可能另有原因：记录点名的是别的库的类（反序列化漏洞里的 gadget），或者该类在比当前更晚的版本才加入，这时当前版本里也就没有这个缺陷；
- 厂商公告点名了别的模块：装了 `spring` 数据集时，Spring 自己对该 CVE 的公告点名了该项目的模块，却没有点这一个。公告点名的模块按名落到，如同记录点了它们；但不据此剔除任何组件对：厂商点的可能是功能的使用入口，而不是修复实际改动的共享模块（CVE-2025-41232 的修复只改了 `spring-security-core`，公告点的是 `spring-security-aspects`）。点名了模块且 OSV 也有归属的 Spring 公告中，有 23/137 条与 OSV 所列的包一个都不重合（2026 年 10 月）；
- 修复改动的类都不在此 jar 中：装了 `fixes` 数据集时，读取记录所引用的、该项目自己仓库里的 GitHub 提交，取其修改、删除或改名的主代码类（按修复前的类名；NVD 给某些提交标了 Patch 时只取这些提交），而该 jar 一个都没有。主代码包括 `src/main/` 下 `java`、带版本号的 Java 或 JDK 目录（如 `java17`、`jdk1.4`）、`kotlin`、`groovy` 和 `scala` 中的 Java 文件，以及 Tomcat 这类 Ant 构建顶层 `java/` 中的 Java 文件。`resources` 或 `webapp` 中的模板不计入。NVD 尚未分析的记录，其 CNA 记录引用的提交，只在 OSV 已归属、且产品名相同的 CVE 所引用的仓库里才算；Apache Tomcat 的安全页为该 CVE 列出的提交也算。OSV 归到某个模块、而 OSV 还知道该项目其他模块的 CVE（即上文会落到别的模块 jar 上的那类），其 OSV 公告和 NVD 记录引用的提交，在 NVD 标了 Patch、或该项目另有公告引用同一仓库时也算。多版本 jar 的版本目录、重定位副本，以及按上一条可能属于该库的类，都算。修复新增的类单独列出、不拿来查，因为受影响的版本本来就没有它们。jar 里有其中一部分类的不标记：修复常常顺带改了各模块共用的类。类缺失也可能另有原因：它在较早的版本里叫别的名字，或者被引用为修复的提交并不就是修复本身。在下文那份交付物的候选中，656 个组件对里标出了 102 个，其中经复核的 73 个没有一个被判为成立或可能成立。三份交付物中 Apache Tomcat 的记录落到的 70 个组件对里，落在修复没改动的模块上的 39 个全部标出，其余的一个也没标。

候选是供人工复核的线索。CPE 指的是产品，产品可能比组件宽：一个 CPE 可能代表一个框架的所有模块（如上面的 netty），也可能代表某厂商多种语言的驱动。候选不计入发现，不参与 `--fail-on`，也不写进两份 SBOM 和 `vulnerabilities.csv`。它们写在 `binwitness.json`（`candidates`，每条关联的依据在 `candidate_links`）和 `candidates.csv` 中。`candidates.csv` 的「学到的关联」列形如 `3/6 / 3/4 / 3/6; versions meet on 3 of 3`：该包带此 CPE 的 CVE 数 / 带任意 CPE 的 CVE 数，该 CPE 已归属 CVE 中同一项目的数量 / 已归属 CVE 总数，按整个项目算的第一组数，以及学习所依据、两边都给出版本的 CVE 中有几个版本相交。下一列列出学到这条关联所依据的 CVE。后面几列给出该组件对是怎么来的（学到的关联、为迁移坐标学到的关联、OSV 归到另一个模块的 CVE 经学到的关联、记录点名、厂商公告点名，或 [CNA 记录](#nvd-之前cna-的记录)的某种落法）、版本由谁判定，CNA 的名称、其记录写的产品名和发布日期，厂商公告点名的模块、修复改动的类（及其中该 jar 有的类、读取所依据的提交），以及上述各项标记。

新 CVE 也往往先出现在候选里。CVE 带着 CPE 发布后，常常要过几周甚至几个月才有公告指名到包。在一份约 1,100 个 jar 的交付物（2026 年 10 月下旬扫描）的候选中，复核判为对至少一个组件成立或可能成立的记录有 37 条，其中 30 条发布于 2026 年 6 月以后，36 条只有 GitHub 未审核的公告。CNA 的记录又带来 64 条 NVD 还没配 CPE 的记录，其中 47 条发布于 2026 年 10 月；经复核的 40 条中，32 条对至少一个组件成立或可能成立。

不论哪种查询方式，候选都来自本地副本：`nvd` 数据集和各生态的 OSV 数据集（`binwitness db sync nvd vulns`），装了时还有 `cvelist` 记录、`spring` 公告和 `fixes`。只有判断迁移和打包方式用的 POM、其他模块 jar 的文件目录从 Maven 仓库读取，离线扫描时从缓存读。联网扫描的发现来自在线服务，候选仍来自这些副本。副本的日期写在摘要里，也写在 `candidates.csv` 的每一行。没有这些副本时，摘要写明候选未检查，从不说没有候选。NVD 尚在等待分析的记录还没有 CPE，摘要按状态给出其数量。

### NVD 之前：CNA 的记录

CNA（给 CVE 编号的机构：Apache、GitHub、VulnCheck 等 500 多家）发布记录后，NVD 要过几天到几个月才给它配上 CPE，还有许多被无限期搁置。在此之前，只有 CNA 自己的记录。装了 `cvelist` 数据集时，binwitness 读取 CVE 项目在 [cvelistV5](https://github.com/CVEProject/cvelistV5) 中发布的这些记录，只看 OSV 没有归属给任何包的 CVE。记录有四种落到组件上的方式，写在组件对的 `basis` 中：

| `basis` | 记录怎样落到组件上 |
|---|---|
| `cna_package` | 按它点名的包：`groupId:artifactId`，或一个 Maven 仓库地址、其路径是 OSV 或哈希索引认识的某个包的坐标。该模块的其他构建按记录点名坐标时的规则落到 |
| `cna_cpe` | 按它带的、与该包关联的 CPE，规则同上 |
| `cna_learned` | 按它的产品名，像 CPE 一样与包关联：用上面四个条件，从 OSV 已归属、且 CNA 记录只写了一个产品的 CVE 学出。产品名按词比较，「The Eclipse Foundation / Eclipse Jetty」和「eclipse / jetty.project」是同一个产品。该包与产品只共享一个 CVE 时，还要能从产品名读出是这个包。产品名里除 java、server、apache 之类以外的某个词，是 artifactId 里的一个词 |
| `advisory_direct` | 装了 `spring` 数据集时，Spring 对该 CVE 的公告点名了该模块，并给出受影响版本 |

CPE 和产品名只在 NVD 还没分析这条记录时才代表包，记录自己点名了包的也不用。NVD 已分析、但其 CPE 与该包没有关联的记录，多半说的是别的产品。2026 年 10 月若对这类记录也按产品名落，会把 Adobe Experience Manager 的 1,023 条记录落到 ACS AEM Commons 库上，把 Oracle「MySQL Connectors」的 19 条（说的是 Connector/Python）落到 Java 驱动上。点名的包和公告点名的模块对任何记录都有效，除非 NVD 给这条记录的 CPE 与该组件有关联，这时由 NVD 的版本判定。每个组件对只给一次，取第一种落到的方式：NVD 学到的关联、NVD 记录或厂商公告点名的模块，然后按上表顺序。`versions_from` 写明版本由谁判定（`nvd`、`cna` 或 `advisory`），`record_from` 写明 NVD 有带 CPE 的这条记录（`nvd`），还是只有 CNA 的（`cna`）。每条候选都给出 CNA 的简称及其记录的日期（`cna`、`cna_published`、`cna_updated`）。

版本按 CVE JSON 5 的原义读取。多个区间覆盖同一版本时，依次优先取 `unaffected`、`affected`、`unknown`。不在任何区间内的，由记录的默认状态决定：`affected` 判为受影响，但与带上界的受影响区间（含 `<` 或 `<=`）并列时不算，因为高于上界的版本，厂商没看过的可能与确认受影响的一样大；`unaffected` 判为不受影响；`unknown` 或没有默认状态时判不了。**默认状态判为不受影响的版本，只是厂商没有列出，不等于厂商确认它安全**：CNA 通常只列自己还在维护的版本线，更早的线可能也有这个缺陷，只是没人提。判不了的记录不给出，摘要把该组件对计为未列入。git 提交区间不读。类型写 `semver`、内容却是 Maven 版本的区间（Tomcat 的 `9.0.0.M1`）按 Maven 比较；区间起点写成产品名加文字的（「Apache Ant 1.9.x」到 1.9.15），从文字给出的版本线算起。若上界用 `lessThanOrEqual`，则包含 1.9.15。

NVD 记录的各项标记照样适用，从 CNA 的描述和它点名的程序文件中读取；另加一项：

- 只在所列版本线以下（`below_listed_lines`）：记录给出了两条及以上版本线的受影响区间，而该版本只落在从最早版本起的那一段里，且所在的线比这一段上界所在的线更老。这是厂商列出了自己维护的线，顺手把更老的线一起划了进去，并没有看过：Spring 对 CVE-2026-47857 的公告列出 reactor-core 到 3.4.41，以及 3.5 和 3.8 两条线，于是 3.3.13 被标出。只有一段从最早版本起的区间的不标：那是厂商明说此前的版本全部受影响。

经 CPE 或产品名落到的组件对，在记录正文点名了项目的另一个模块时不列入（与 NVD 记录相同），CNA 的包名只是 artifactId 词干、把这个构建排除在外时（Bouncy Castle 写的是 `bcprov`、`bcpg`）也不列入。摘要按原因给出未列入的组件对数，并按 `basis` 和 `versions_from` 给出组件对数。

### 升级建议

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

目标版本的选法：

- 候选是比当前版本更晚的已发布版本。除非当前用的就是预发布版，否则不考虑预发布版，也不考虑已弃用的 npm 版本和已撤回（yanked）的 Python 版本。只有某个预发布版能离开更多公告时，会在注意事项中点名。
- 每个候选都拿该包的全部公告来核对，包括不影响当前版本的那些，所以不会建议一个被更晚公告覆盖的版本。按严重度加权，剩余发现最少者胜出（一条严重压过任意条高危；没有评级的按中危计）；相同时取最低版本。
- 版本线按版本号的第一个数字划分（`2.x`）；日历式版本（`20231013`）算一条线，npm 和 Python 的每个 `0.y` 各算一条线。只有更晚的版本线既优于在用版本、又优于当前线上最好的候选（如有），才给出 `upgrade-across-major`。当前线上最好的候选也优于在用版本时，会一并列出。
- 公告写了、但从未发布的修复版本（某个分支已停止发版，或包改名后修复登记在旧名下）列入 `fix_versions_not_published`，从不作为建议。
- 变体构建在迁移坐标后也保留原变体。Guava 的 `-jre` 构建沿用 `-jre`，驱动的 `.jre11` 构建沿用 `.jre11`。目标版本不再带变体后缀时，标记 `flavor-dropped`。当前版本没有变体、而最佳目标带变体（`1.2.83_noneautotype`）时，注意事项会说明并列出其他选择。几个变体效果相同时全部列出（`33.7.2-android or 33.7.2-jre`）。
- 同一 group、同一版本的 Maven 构件（`spring-core`、`spring-web`、`spring-webmvc` 5.3.4）是一起发布、一起升级的，因此算作一个发布族，只给一个目标：所有成员都发布过的某个版本，按全体成员的公告来选。发布族列在 `upgrade_families` 中，每个成员在 `upgrade_family` 中写明所属的族，`per_member` 给出各成员单独升级时需要的版本。有成员停止发布时，注意事项会说明。
- 注意事项写明建议本身不知道的情况：打包在别的构件里的组件要随宿主一起换；被修改过的 jar 可能带有本地改动；声明出来的坐标未经核实；经同一文件的另一个坐标查到的发现，其修复版本单独列出；开发依赖可能并不随产品交付；要求某个 npm 包的一方可能不接受目标版本（见 [npm 包由谁带入](#npm-包由谁带入)）；目标版本的许可证比当前版本更严、或是 binwitness 不认识的许可证时，两边的许可证都会写明（`license-changes`，例如 Elasticsearch 7.11 从 Apache-2.0 改成了 Elastic-2.0 或 SSPL-1.0）。两边都以包仓库登记的为准，查许可证时才核对。

版本列表来自 Maven Central 上的 `maven-metadata.xml`（指定 `--maven-mirror` 时经由镜像）和 `--maven-repo` 仓库、npm registry，以及 PyPI。装了本地哈希索引时，`auto` 模式下只要索引里包含公告提到的全部修复版本，就用索引，建议中会注明列表截至索引的日期。仅有 `2.0.0-RC1` 等预发布版不能证明 `2.0.0` 已发布。`local` 模式下索引是唯一的列表，所以索引中没有的修复版本会让结论成为 `unverified`，而不是 `no-published-fix`；npm 和 Python 的升级建议需要 registry 或缓存中的回答。结论为 `partial`、`no-published-fix` 或 `upgrade-across-major` 的 Maven 构件，是否迁到了新坐标要读它最新一版的 POM，离线扫描时从缓存里读。`relocation-unchecked` 会说明是无法确定是否迁移，还是已知新坐标但读不到它的版本列表或公告。比较新旧坐标时，每个目标版本保留和新引入的发现都计入，两个坐标对同一编号的评级不一致时取较高者。

### 可达性

一条发现说明交付的版本受影响。缺陷能否被利用，要依次看四层：组件在不在；有缺陷的代码会不会被调用；攻击者的输入能否到达这段代码；权限、配置和环境是否满足缺陷的条件。对 Java，binwitness 回答第二层，粒度到类，并把答案标注在每条发现上。其他三层不做判断。不因标注删除、降级任何发现，也不从计数里扣除：它是给审查者的证据，不是过滤器。

每一对「发现 + 它影响的组件」得到三种答案之一，写在 `reachability.finding`：

| 答案 | 含义 |
|---|---|
| `potential_path` | 从应用的代码出发，有一条类链通到修复改动的类或公告点名的类。每一步注明是字节码确认的，还是按名称或框架规则推断的；`evidence` 取最弱一步的证据，起点也算在内。类链在 `chain`，起点在 `entry`（只因某个文件或规则才算入口的，带 `inferred_from`），搜索的是哪个应用在 `application`，到达的目标在 `reached`。链从应用自己的、与目标同名的类出发时带 `same_name`：运行时加载的是哪一份不确定，这样的答案最高只到 `name_rule` |
| `no_path_found` | 在分析范围内没找到类链。**这不代表缺陷不可利用**：分析看不到下面列出的那些情形。`searched` 给出搜索从多少个应用、多少个入口类出发、到达了多少个类；有 `if_created` 时，它给出假如分析之外的东西（按配置行事的框架、反序列化器）创建了分析到的代码都没有创建的某个类时会有的那条链：目标 `target`、必须创建的类 `assumes`（按链上每一次动态分派依次列一组，每组创建其中之一，各组都要满足）、链的起点 `entry`（`inferred_from` 同上）、应用 `application` 和类链 `chain`。`serializable_targets` 列出实现了 `Serializable`、并且它本身或它的某个子类可以实例化的目标：攻击者的序列化流不经任何调用路径就能造出一个。这只是从类型看出的提示：应用是否反序列化攻击者可控的数据，不作判断。有的修复提交没读到时带 `fix_incomplete`：只有这些提交改动的类不在目标里 |
| `not_analysed` | 没有搜索，`reason_code` 写明原因：组件不是 Java（`not_java`）；组件所在的应用里没有应用代码（`no_application_code`），或者有、但一个类文件也读不了（`application_unreadable`）；没读到组件的类（`classes_unknown`）；修复和公告都没点名它含有的类（`no_target`）；修复或公告点名的类全部只含编译期常量，编译器会把常量复制进调用方（`constants_only`）；每个目标在应用的类目录里都有同名的类，加载的是那个类而不是组件里的（`target_shadowed`）；选项关闭（`turned_off`：加了 `--no-reachability` 时每一对 Java 的仍给出这个答案，免得把「没有标注」读成「不可达」） |

每个答案都带 `judged`，写明它判断了什么：应用的类能否调用到发现涉及的类；不判断攻击者的输入能否到达，也不判断权限、配置和环境。`not_analysed` 什么都没判断。一个组件出现在几个应用里（两个 war）时，取其中最强的答案，`applications` 分别列出有路径的、没路径的，以及没有搜索的应用和原因（`not_searched`；应用自己的类遮住了它含有的每个目标时是 `target_shadowed`）。组件含有、但被应用自己的同名类遮住的目标列在 `shadowed_targets`；简述里写明搜索了几个目标。`no_path_found` 的组件还在别的应用里、而那个应用因为类文件读不了或自己的类遮住了目标而没有搜索时，简述里会写明。

搜索用标准库的解析器读交付物里的每个类文件，什么都不加载、不运行。

- **应用**各自单独搜索：每个 war、每个 Spring Boot jar，以及两者之外的部分。一个 war 的类，不论放在 war 的哪个目录，都调用不到另一个 war 的类。war 还看得到交付物里不在任何 war 或 Spring Boot jar 里的 jar（EAR 的 `lib/`、随附的服务器库），因为它的类加载器的父加载器可能装着它们，但看不到 jar 之外的散类文件；Spring Boot jar 只看得到自己的。应用的类加载器先加载类目录（`WEB-INF/classes`、`BOOT-INF/classes`），后加载 jar，所以 jar 里与类目录同名的类不计入；共享 jar 里的那份保留，因为父加载器可能先加载它。同名类剩下几份且内容不同时，不确定加载的是哪一份：只有其中几份才有的一步记为 `name_rule`，并注明是哪一份。jar 在 `META-INF/versions/` 下放的同一个类的各版本也算几份，因为加载哪一份取决于应用跑在哪个 Java 上。版本目录和基础目录中的 `META-INF/services` 文件列出的服务提供者合并计算。
- **入口**是应用自己的类，各注明种类（Spring 请求映射、JAX-RS 资源、servlet、Web 服务、RPC 服务、`main` 方法、应用类）：所有 jar 之外的类（`WEB-INF/classes`、`BOOT-INF/classes`），打包应用的类目录（`BOOT-INF/classes`、`WEB-INF/classes`；归档根目录的 Spring Boot 加载器即使在清单中点名也不算入口），以及不属于任何已发布库的非打包 jar（自有的、未识别且不在某个库里面的、或声明的坐标在哪个发布仓库都没有的，包括 `SNAPSHOT` 版本）里的类，shade 进去的库除外。另一些入口是推断的，与按名称推断的一步同级：应用的 `web.xml` 声明的 servlet、filter 和 listener；被另一个应用文件点名的类（Spring XML 里的 bean、`web.xml` 里的上下文类）；以及在 war 里，库的 `web-fragment.xml` 声明的、或库的 servlet 注解标出的 servlet、filter、listener，和库的 `ServletContainerInitializer`。应用类目录为空时，仍会从应用资源和清单推断入口。只在注释里出现的类名不算。
- **目标**是修复改动的类，以及公告正文点名的类（嵌套类也算，如 `Parser$Inner`）。两者都算：Log4Shell 的修复改的是 `JndiManager`，公告点名的是 `JndiLookup`。修复从发现的各条记录所引用的 GitHub 提交和拉取请求的 diff 读出，分两层取：先取标为补丁（本地 `fixes` 数据集或本地 `nvd` 数据集里 NVD 记录标的）以及 OSV 记录标为修复的全部，没有再取引用到的全部；取到哪一层，它的提交和拉取请求都读。从不取：漏洞库自己的提交。被引用的提交所在仓库不在该包已归属记录引用过的仓库之中时（这些记录一个仓库都没引用时就是全部），`fixes` 数据集把它当作其他项目（比如捆绑了该组件的产品）的提交。这是推断，因为那些记录可能只引用了项目的部分仓库：这样的提交不凭 NVD 的补丁标记（`targets_from` 写明被略过的标记，没留下任何提交或拉取请求时写在 `fix.note`）或单纯引用取用，OSV 记录标为修复时照取。数据集因为没有旁证（NVD 没标、也没有别的记录引用那个仓库）而划开的提交，等 NVD 标为补丁或 OSV 记录标为修复后就取，只被引用时不取；1.3.0 之前同步的数据集没写划开的原因，在 `db sync fixes` 之前都按这一种对待。本地 `fixes` 数据集已读过的提交直接用；其余的，以及较早版本读的，本版本取过的从缓存读，没取过的去取。较早版本读的，在 `db sync fixes` 重新读过之前一直如此：`db status` 会报出还有几个，扫描时没取到的（比如离线）会写明缺了几个，并提示同步。git 加了引号的路径（比如含非 ASCII 字节的）照 git 的写法还原；diff 超过 16 MB 的，或文件头读不了的（带引号的名字里有 git 不会写的转义、缺第二个路径），不读，并注明。`targets_from` 写明来源、层、谁标的、diff 从哪里读的，如 `fix commits (marked as the patch in the local fixes dataset; read from the local fixes dataset)`；最后一层写 `cited, none marked as the fix`，让依据较弱这一点看得出来。`targets_total` 是目标数，`targets_searched` 是其中在有入口的应用里、没被遮住的个数：有目标被遮住（`shadowed_targets`）或只在没有入口的地方时，它比前者少。只含编译期常量的类（至少有一个字段且全部是带 `ConstantValue` 的 `static final`，仅有 `()V` 签名的 `<init>`/`<clinit>` 方法，父类为 `java.lang.Object`，无接口、无类注解，且不引用其他非 JDK 类）会被排除在目标之外并列在 `constants_only_targets`，因为 `javac` 会把常量的值直接复制进使用它的代码、运行时不再引用该类；排除后不剩目标时，这一对记为 `not_analysed`（`constants_only`）。
- 从一个类到下一个类的**每一步**，按证据分：

| 证据 | 走这一步的条件 |
|---|---|
| `bytecode` | 这个类调用下一个类的方法、使用它的字段、创建它、继承或实现它，或用它的方法做 lambda、方法引用（造出的函数对象被调用时就会执行） |
| `name_rule` | 类名符合下文的反射推断规则，或这个类的字符串常量或类字面量（`Foo.class`）写着下一个类的名字，`META-INF/services` 文件把下一个类登记为实现，这个类按名称读取的资源列出了它（一个常量里用逗号、分号或空白列了几个名字时，逐个算），或这个类把下一个类的某个方法的方法句柄当常量加载、却看不到对句柄的调用。按名读取 `META-INF/MANIFEST.MF` 不产生到清单所列类的步骤。反射可以创建、调用这样点了名的类。同名类内容不同的几份里只有部分才有的一步，以及起点是按文件或框架规则推断的入口的整条链，也是这一级 |
| `type_hierarchy` | 这个类经动态分派（`invokevirtual`、`invokeinterface`）调用某个类型的实例方法，下一个类是这个类型的子类型、声明了同名同描述符的非抽象实例方法，它本身或继承这个方法（中间没有别的类再声明它）的子类可以实例化，但搜索到达的代码都没有创建它（类层次分析，CHA）。这样的一步从不构成潜在路径，只用于 `if_created`，其 `assumes` 点名必须被创建的类 |

调用 `Class.forName` 或 `ClassLoader.loadClass` 的类，还会按同一份类文件里的字符串常量推断拼出的名字。常量要用作前缀或后缀，必须由 `ldc` 或 `ldc_w` 加载，且同一方法里有字符串拼接。拼接包括调用 `StringBuilder.append`、`StringBuffer.append`、`String.concat`，以及由 `StringConcatFactory` 引导的 `invokedynamic`。点分前缀至少三段，可以停在半个标识符上。后缀以 `.` 或 `$` 开头，后接标识符。中间是非空的一段标识符字符，如 `org.apache.activemq.openwire.v` + `12` + `.MarshallerFactory`。没有后缀时，前缀必须以点结尾，后面只能接不含 `$` 的简单类名。这个较宽的规则排除 `java.`、`javax.`、`jdk.`、`sun.`、`com.sun.`，同一模式匹配超过 32 个类就全部跳过。已经是完整类名的常量仍按完整名字匹配。推断排除自身，也不能证明调用实际收到了哪些字符串。

只算类的代码真正做的事：调用、读写、创建、加载的指令，以及它执行的 `invokedynamic` 的引导方法；常量池里有、代码没用到的引用不构成一步。读不了的类文件连同原因列出，不做猜测：文件被截断、含不该有的指令、操作数或常量、注解嵌套超过 32 层，或大于 16 MB。读的同时检查读到的部分；这不是 JVM 的校验，没读的部分不检查。读不了的类文件不影响扫描的其他结果：组件、发现、计数和警告都与加 `--no-reachability` 时相同。`META-INF/services` 文件照 `ServiceLoader` 的解码方式按 UTF-8 解码，不合 UTF-8 的字节换成替换字符，含这种字节的名字不点名任何类；其他文件不论什么编码，都按 ASCII 找类名。服务文件，以及注释按行写的其他文件（`.properties`、`spring.factories`、YAML），注释到行尾为止，行尾同 Java 一样只认 CR、LF 或两者相连，不认别的行分隔符；XML 注释到 `-->` 为止。

到达的目标里，给出的链通向证据最强的那个；同样强的，公告点名的类优先于只是修复改动过的类；再取按名称推断的步数最少的，再取总步数最少的。在类这一级，经接口的调用不需要推断：创建实现类的那个类引用了它，搜索从那里就能到。用反射的类计入 `insufficient_evidence`，因为它们还可能到达名称规则推断不到的类。

Spring Web 应用里的 Log4Shell 说明了为什么要跟着名称走。log4j-api 在运行时经 `META-INF/services` 文件和一个类字面量找到 log4j-core，log4j-core 的 `Interpolator` 又按类名加载 `JndiLookup`：

```
OrderController → LogManager → Provider → Log4jProvider → Log4jContextFactory → AbstractConfiguration
  → Interpolator → JndiLookup
```

这条发现得到按名称推断的潜在路径；只看直接引用的搜索会报告未发现路径。

「未发现路径」只在分析看得到的范围内成立。分析不跟踪：

- 类名完全在运行时取得，或超出上述常量前后缀规则的反射
- 动态代理和运行时生成的字节码
- 按类型的依赖注入，以及上面所列入口之外的注解（应用自己的类全部算作入口）
- 从交付物之外加载的类（应用服务器的、插件的、JDK 的）
- JDK 的回调，除非被回调的类从别处能到达
- 反序列化：`Serializable` 类可以不经任何调用路径，从攻击者的流里实例化
- 不写完整类名来点名类的配置文件（XML、YAML、properties）
- 调用 Java 代码的脚本、模板和表达式语言
- 原生代码

`binwitness.json` 在顶层的 `reachability` 里把这些统一写明一次：声明、每个应用读到和到达的类、按种类分的入口类、读不了的类文件及原因、读不了的可能点名类的文件（`web.xml`、服务文件等，`unreadable_resources`）、不覆盖的内容。单个条目损坏时，其他条目照常分析。整个 jar 打不开时，因无法确定其中的类数，在 `unreadable_classes` 中计为一个缺口。摘要的 `reachable` 一行统计各答案的数量，给出未分析的占比及原因、有多少对所依据的修复提交没能读全（JSON 摘要里的 `fix_partly_unread`）、有多少对有目标没被搜索（`targets_partly_searched`），以及有多少对有含该组件的应用没被搜索（`applications_partly_searched`）；最严重的发现标的是它影响的各组件里最强的答案，影响几个组件时再注明各条路径的证据（`[path: bytecode in 1, by name in 1 of 2 components]`、`[no path found; some fix commits unread]`）。读取并搜索一个含 24 个 jar、10,224 个类的 war，扫描约多花两秒半；每个修复 diff 只取一次，同时最多取四个，缓存的是从中读出的类名。失败五次后，这次扫描不再向 GitHub 发请求；以前扫描读到的结果照样使用。

## 本地数据集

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
| `nvd` | 指名了应用（CPE）的 NVD CVE 记录，用于[候选](#nvd-候选) | 下载 235 MB，占用 225 MB；之后每天 15 MB |
| `cvelist` | CNA 发布的 CVE 记录原文（[cvelistV5](https://github.com/CVEProject/cvelistV5)），用于 [NVD 还没配 CPE 的候选](#nvd-之前cna-的记录)；需先装 `osv-maven` | 下载 650 MB，占用 130 MB；之后每天约 5 MB |
| `spring` | Spring 各项目的安全公告（[spring.io](https://spring.io/security)），取每条点名的模块和版本，用于[候选](#nvd-候选) | 下载 260 kB，占用 140 kB |
| `fixes` | CVE 记录引用为修复的 GitHub 提交、以及 Apache Tomcat 安全页列出的提交改动了哪些类，用于[候选](#nvd-候选)；需先装 `nvd` 和 `osv-maven`，CNA 记录引用的提交还需 `cvelist` | 从 github.com 取约 4500 个提交，首次需半小时以上：下载 50~90 MB，占用 2.2 MB |

分组：`vulns`（三个 OSV 数据集和 `kev`）、`java`（`osv-maven`、`kev`、`maven-hashes`）、`all`（以上全部再加 `nvd`、`cvelist`、`spring` 和 `fixes`）。数据集保存在 `~/.cache/binwitness/datasets`（可用 `--db-dir` 或 `$BINWITNESS_DB` 指定）。

发布方允许的地方都做增量更新。OSV 维护一份按修改时间排列的记录清单，所以每次更新只取上次以来改动过的记录。改动超过 5,000 条，或距上次完整下载已满一个月时，改为重新下载整个压缩包，这样也会去掉上游已删除的记录。KEV 目录和 Spring 公告都很小，每次整份获取；spring.io 修订公告时不注明修订日期，所以按内容比对，有变化就整份替换。同步 `fixes` 时，保存的内容格式损坏的提交，以及 1.3.0 之前的版本读过的提交（它们会读错 git 加了引号的路径），会重新获取。1.3.0 到 1.3.2 读过的提交，1.3.3 只重新获取其中把 `resources`、`webapp` 这类现在不再算主代码的 `src/main` 目录下的文件计为主代码的。路径中有 `src/main/<源码目录>/` 时优先按它认类，只有路径中没有 `src` 目录时才按顶层 `java/` 的 Ant 布局认类。数据集和 diff 缓存中旧规则误认的条目读取时就地纠正，离线也能用，不为此重新下载。读不了的提交（找不到、太大）不重新获取。CNA 记录引用的提交只在装了 `cvelist` 时才读：先同步 `cvelist` 再同步 `fixes`（`all` 就是这个顺序）。同步带来了 `osv-maven`、`nvd` 或 `cvelist` 的新记录、却没有同步 `fixes` 时，会写明这些记录引用了多少个 `fixes` 还没读的提交。GitHub 限制单个地址的获取量：提交每次只并发取几个，GitHub 不再应答时，同步保留已取到的部分，下一次从那里接着取。Tomcat 安全页每次同步整页读取。

NVD 每年发布一份数据，另有一份最近八天改动过的记录。第一次同步读取每一年的数据；之后只要副本不超过七天，就只读改动记录，其摘要没变时连它也跳过。更旧的副本从各年的数据重新建。每份数据都用 NVD 在旁边公布的 SHA-256 校验。0.4.3 及更早版本存下的副本没有 NVD 给修复提交打的标签，下次同步时会整份重新下载（约 235 MB）；下载完成前，以及任何时候没有网络时，照常使用手头的副本。

CVE 项目发布 cvelistV5 的方式是：每天午夜一份全部记录的快照、每天的改动，以及当天午夜以来每小时的改动。`cvelist` 第一次同步下载最新快照（约 650 MB）和当时这一小时的改动；之后的同步按天补上副本缺的每一天的改动（每天约 5 MB），再加最新一小时的。每天的改动至少保留七周：副本落后超过 40 天，或缺的某一天已不再提供时，重新整份下载。约 40 万条记录中，只保留可能落到 Maven 包的记录正文（约 3.9 万条）：OSV 已归属的、点名了 Maven 包或 CPE 的、点名的产品名也出现在 OSV 已归属 CVE 中的，以及厂商公告点名的。其余只保留编号、CNA、日期和产品名。之后 OSV 的归属让某个产品名变成已知时，其名下记录的正文从仓库逐条补取，每次同步最多 1,000 条；`db status` 写明还剩多少。同步先读仓库的发布列表，副本已是最新一期、且 OSV 的归属没变时，不再做别的。

哈希索引以 Trivy 的 java-db 打底，它每天整体重建为一个 1 GB 的文件，没有增量形式。此后每次同步只应用 Maven Central 每一两周在自己的索引中发布的新增部分（每份 10-50 MB，中央仓会保留几个月的），这样不必重下 1 GB 也能保持最新。底库本身每 180 天重新下载一次（`--hashes-every DAYS`），或在指定 `--full` 时重下。如果中央仓重置了索引，或者本地副本比中央仓仍保留的新增部分还旧，同步会停下来提示使用 `--full`，不会自行开始 1 GB 的下载。

Maven Central 限制单个地址能下载的索引量。所以同步最多每周检查一次新增部分，每应用完一份就保存进度。如果中央仓回复已达上限（HTTP 429），同步立即停止并告诉你何时再试：提前重试只会延长封禁。

大文件（OSV 压缩包、cvelist 快照、哈希索引底库）在服务器支持按范围下载时，切成 8 MB 的块，用四个连接同时下载：单个连接常被压到远低于线路的速度，这样慢连接只拖住一块，拖不住整个文件。所有块都已开始下载后，空闲的连接会把速度不到常见速度一半的那块的剩余部分再下一遍，哪边先下完就用哪边；重复下载的字节合计不超过一块。连接中断时从断点续传，中途放弃的同步在下次运行时接着做，期间文件变了的除外。断点续传收到 HTTP 416 时，只有 `Content-Range` 中的总长度与本地文件大小一致才算完成，否则从头下载。同步失败时保留已安装的副本。同一目录同一时间只能运行一个 `db sync` 或 `db remove`，第二个会直接拒绝，而不是排在一个在慢速线路上可能要下一小时的下载后面等待。

`scan --lookup` 决定如何使用数据集：

| 模式 | 行为 |
|---|---|
| `auto`（默认） | 先查已安装的数据集；其余内容以及数据集不覆盖的内容联网查询。没有数据集时等同于 `online` |
| `local` | 完全不联网：先查已安装的数据集，再查响应缓存。等同于 `--offline` |
| `online` | 忽略已安装的数据集。配合 `--offline` 时，用缓存原样重放之前的一次联网扫描 |

数据集覆盖按哈希识别 jar、漏洞匹配和 KEV 标记。有些查询仍然需要联网，或需要之前联网扫描留下的缓存：哈希索引中没有的 jar 在中央仓公布的校验和、构件本身没写明的许可证、重新构建的 jar 与其发布件的逐条比对、`--class-search`，以及随项目拷入的 JavaScript 文件。`local` 模式下，既不在数据集中、也不在缓存中的内容会被略过，并在警告中计数；因此未能识别的 jar 会注明这一点，因为联网扫描可能认得出它。

装了哈希索引时，索引中有的 jar 只由 jar 本身和索引定名，不查 deps.dev，也不看缓存，所以 `local` 扫描不论缓存里有什么，同一个 jar 的组件名都相同，`auto` 与 `local` 定名一致。索引中没有的 jar 依次查 deps.dev（列出同一文件的全部坐标，但不收分类器 jar，如 `json-lib-2.4-jdk15.jar`）和 Maven Central 搜索。索引里只有重新发布的副本、jar 本身又没有能被索引印证的指向原件的线索时，`local` 与 `online` 两种扫描得出的组件名仍可能不同：`online` 扫描识别 jar 时不读索引，而 deps.dev 会列出其他坐标。

结果中记录了读过哪些本地数据集以及它们的时效（`data_sources.local`）；`online` 扫描的候选也取自本地数据集，同样记录。结论查自哪里看 `options.lookup`。数据集超过七天未同步会产生警告，多个数据集合并成一行。

每个数据集都由你的机器直接从发布方下载，并遵守发布方的条款：OSV 来自 Google 的公共存储桶（每条记录带有其来源数据库的许可证），哈希索引来自 Aqua Security 在 ghcr.io 上的 `trivy-java-db` 镜像和 Maven Central 的索引，KEV 目录来自 CISA，CVE 记录来自 NVD 的数据源和 CVE 项目在 GitHub 上的 cvelistV5 仓库，Spring 公告来自 spring.io，修复提交来自 github.com，Tomcat 安全页来自 tomcat.apache.org。binwitness 使用 NVD 的数据，但未经 NVD 认可或认证。

## 对比两次扫描

```
binwitness compare first/ second/ -o comparison
```

用于复测：新一版交付对上一版的发现做了什么。两个参数都是 `binwitness.json` 或它所在的目录，任何 1.x 版本写的都可以。摘要打印在终端，加 `-o` 时全部内容写入 `comparison.json` 和 `comparison.csv`。这个命令不查询任何服务。发现按 CVE 和包对应，不看版本，每条给出一个状态和原因：

| 状态 | 含义 |
|---|---|
| `fixed` | 组件换成了不受影响的版本，或不再交付 |
| `remaining` | 仍然存在，版本没变，或新版本同样受影响 |
| `new` | 上一次没有：新出现的组件或版本、此后才发布的公告，或上一次没查到的 |
| `unconfirmed` | 没有出现，但新扫描说明不了原因：查询失败；或组件不见了，而它的文件（或装着它的 jar）还在、只是未识别，依赖声明或脚本提到它却没写版本，有文件没读或没查询，或新扫描被要求排除更多内容 |
| `no-longer-reported` | 同一版本仍在交付：变的是公告，不是交付物 |

两次扫描中影响结果的选项（`--exclude`、自有代码前缀、`--class-search` 等）也会对比，不一致时点名，因为它们会让发现出现或消失。组件不见了、同一漏洞却还在另一个包里（比如换了坐标），旧包那一行会在 `same_vulnerability_in` 里列出它，摘要给出这类行的数目。[NVD 候选](#nvd-候选)不参与对比。

## 核对其他扫描工具的结果

```
binwitness crosscheck out/binwitness.json other-tool.csv -o crosscheck.json
```

另一个工具的结果可以是带 `vulnerabilities` 部分的 CycloneDX JSON，也可以是包含 `component,version,vulnerability` 三列的 CSV。CSV 中的 `component` 写成 `group:artifact`、`npm:name`、`pypi:name` 或 purl。vulnerability 留空表示该工具识别出了这个组件，但没有发现漏洞。

只比较两个工具都识别出、且版本相同的组件，识别上的差异单独列出。CVE 和 GHSA 编号及别名按大小写无关的方式配对，报告保留原写法。CycloneDX 组件的 `purl` 为 null 时会警告并跳过该组件。同一文件的任一发布坐标命中受影响区间，即可确认该发现。binwitness 没有复现的每条发现归入以下一类：

| 类别 | 含义 |
|---|---|
| `confirmed` | GitHub 将该包的这个版本列为受影响 |
| `bundled-module` | 公告针对的是打包在该构件内部的某个模块（netty-all、shade 过的 jar） |
| `version-not-affected` | 该包至少有一条范围可读，且没有范围覆盖该版本 |
| `range-unreadable` | GitHub 列出了该包，但所有版本范围都无法解读 |
| `lookup-failed` | 公告查询失败或返回的记录无法读取 |
| `same-project-other-module` | 公告针对的是同一项目的兄弟模块（把 `netty-codec-http` 的漏洞报到了 `netty-handler` 上） |
| `other-package` | 公告针对的是别的包或别的生态 |
| `unattributed` | 上游公告没有指明任何包（GitHub 的 "unreviewed"），需要人工判断 |
| `no-github-record` / `tool-specific-id` | 没有可供核对的公开记录 |

GitHub 按 CVE 搜索只能找到带有该 CVE 编号的公告，而项目自己发的公告有时只把它列为相关（netty 针对 HTTP/2 Rapid Reset 的公告，CVE-2023-44487）。所以对 GitHub 没有归到该组件名下的 Maven 发现，binwitness 还会读取该组件 groupId 下每个模块的 OSV 公告：有一条影响当前版本并引用了该 CVE 的，判 `confirmed`；引用它的是兄弟模块的，判 `same-project-other-module`。

扫描结果带有[候选](#nvd-候选)时，另一个工具的发现如果同时是本次扫描在同一组件上的候选，会在 `candidate_cpe` 中注明该 CPE，摘要按类别给出数量。这类发现通常属于 `unattributed` 和 `no-github-record`。

使用 GitHub 令牌可以把 API 限额从每小时 60 次提高到 5,000 次。binwitness 依次从 `GITHUB_TOKEN`、`GH_TOKEN` 或 `gh auth token` 读取令牌。

## MCP 服务

`binwitness mcp` 通过 [Model Context Protocol](https://modelcontextprotocol.io)（stdio）让 AI 助手发起扫描、阅读结果。需要可选的 SDK（`pipx install "binwitness[mcp]"` 或 `pip install "binwitness[mcp]"`）。

```
binwitness mcp --root ~/deliveries --lookup local
```

| 选项 | 作用 |
|---|---|
| `--root DIR` | 允许助手扫描或核对其中文件的目录，可重复。路径（含符号链接）先解析，必须落在某个 root 之内。不给 root 时，只能读取按路径打开的已有结果 |
| `--lookup auto\|local\|online` | 扫描最多能用到的查询方式；单次工具调用只能要求更少，不能更多。`local` 时不发送任何内容，也不提供 `crosscheck`。默认 `auto` |
| `--allow-class-search` | 允许扫描使用会发送类名的 `--class-search`（默认关闭） |
| `--code-access none\|library\|masked\|full` | 允许 MCP 服务向客户端返回多少字节码、配置和本地事实；单次工具调用只能要求更少，不能更多。默认 `none`（不返回任何字节码或配置）。非 `none` 时，`start_scan` 会自动带上 `--keep-code` |
| `--results DIR` | 扫描结果存放位置（默认 `~/.local/share/binwitness/scans`，Windows 上为 `%LOCALAPPDATA%\binwitness\scans`） |
| `--cache-dir`、`--db-dir`、`--maven-mirror`、`--maven-repo`、`--workers`、`--max-age` | 同 `scan` |

Claude Code：

```
claude mcp add binwitness -- binwitness mcp --root /home/me/deliveries --lookup local
```

Claude Desktop、Cursor 等用 `mcpServers` JSON 文件配置的客户端填同样的命令：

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

| 工具 | 作用 | 发送 |
|---|---|---|
| `start_scan` | 在单独的 `binwitness scan` 进程中扫描 root 下的文件，立即返回扫描编号；同一时间只跑一个 | 按所选查询方式，与 `scan` 相同 |
| `scan_status` | 运行中（已用时间、最后一行进度）、已完成、失败（日志末尾），或 `unreadable`（附 `job.json` 读取错误） | 无 |
| `open_result` | 登记一个之前生成的 `binwitness.json` 并给出概览 | 无 |
| `list_scans` | 结果目录中的扫描，以及本次会话打开的结果。`job.json` 损坏时只将对应扫描标为 `unreadable` | 无 |
| `overview` | 计数、带建议的最严重发现、升级结论、许可证分类，以及按证据来源和佐证情况统计的候选数量 | 无 |
| `list_components` | 每个组件一行，可按文本、严重度、生态、许可证分类或升级结论筛选；每页 20 条，最多 100 条 | 无 |
| `list_unidentified` | 未能识别的 jar、原因、清单提示 `hint`（同时写入 `declared`）、`embedded_coordinates` 及已有的 `same_content_as` 匹配 | 无 |
| `get_component` | 按 purl 或完整名称查一个组件：证据、文件、带修复版本和建议的发现、升级建议、npm 包由谁带入；出现位置按需给出。只给名称的一部分时，列出包含它的名称，不会把其中某个当作答案 | 无 |
| `get_vulnerability` | 一条发现及其 OSV 记录：详情、受影响范围、参考链接；已有审阅记录时一并附带 `reviews` | 本地数据集没有该记录且允许联网时，向 OSV 发送公告编号 |
| `upgrade_plan` | 按严重程度排列的步骤：移除、升级、替换，或为内嵌组件更换宿主；每一步写明能消除什么、还剩什么及注意事项，npm 包还写明由谁带入。一个发布族是一步，`per_member` 只列有自己的目标或还剩发现的成员 | 无 |
| `list_candidates` | 本次扫描的 [NVD 候选](#nvd-候选)，有未标记组件的排在前面，再按严重程度排列，可按文本（组件、CPE 或 CNA 记录写的产品名）、严重度筛选，或去掉有争议的 | 无 |
| `get_candidate` | 一条候选：截至上次同步的 NVD 记录，NVD 还没配 CPE 时则是 CNA 的记录（状态、描述、CVSS、CWE、参考链接、CNA 及其日期）、它落到的组件及版本范围和由谁判定、每个组件的标记、每个 CPE 是怎么学到的，以及把它当作发现之前要核对什么 | 无 |
| `crosscheck` | 拿另一个扫描工具的导出结果与某次扫描核对归类，完整报告存盘 | 与 `crosscheck` 相同；`--lookup local` 时不提供 |
| `get_chain` | 一条发现及对应组件的可达性调用链，含类信息和每步边的原因（`masked` 时同步脱敏） | 无 |
| `get_class` | 反汇编出的类大纲（字段、注解与方法签名，不含方法体）；受 `--code-access` 限制 | 无 |
| `get_method` | 单个方法的反汇编字节码（按指令偏移分页、限制长度）；受 `--code-access` 限制 | 无 |
| `list_resources` | 列出代码库中收集的应用配置文件（仅 `masked` 与 `full` 可用；`masked` 时非常见路径按代号替换） | 无 |
| `read_resource` | 读取代码库中的单个配置文件（`masked` 下保留结构与白名单值，`full` 下给原文） | 无 |
| `get_facts` | 在本地对代码库运行固定规则检查，返回布尔判断与稳定编号（`F1`、`F2`…），绝不返回原始密钥或配置前缀 | 无 |
| `record_review` | 追加一条由助手给出的审阅记录（`call`、`input`、`config`、`other`；`yes`、`no`、`unsure`）到 `<scan dir>/reviews.json`，并核验所引证据 | 无 |
| `list_reviews` | 列出本次扫描已记录的审阅，可按发现编号、组件、维度或结论筛选 | 无 |

### 代码访问、本地事实、审阅记录与披露日志

默认情况（`--code-access none`）下，MCP 服务绝不向客户端返回任何字节码、配置文件或本地事实。调高 `--code-access` 后，助手可以顺着可达性调用链查看反汇编字节码和配置，进一步核实缺陷方法是否真的被调用或受配置影响：

| 级别 | 客户端能读到什么 |
|---|---|
| `none` | 默认——只有元数据、发现、候选和可达性摘要，不含任何代码、配置或本地事实 |
| `library` | 已识别且发布在 Maven Central 的第三方库类的反汇编（纯公开代码），以及库级本地事实（`get_facts` 不带应用方法名） |
| `masked` | 在 `library` 基础上，开放**落在可达性调用链上的应用类**、应用配置文件和 `get_facts`；应用类名、方法/字段名、包名、自有坐标、未识别 jar 名、字符串、大数字和字节数组初始化会被替换为确定性代号（`C<n>`、`m<n>`、`f<n>`、`P<n>`、`J<n>.ext`、`R<n>.ext`、`K<n>`、`<string:KIND>`、`<number>`、`<bytes:N>`），所有既有工具的输出也用同一张映射表清洗 |
| `full` | 代码库中所有类和全部配置文件的原始反汇编与原文，以及未脱敏的事实位置 |

代码检查读取的是 `binwitness scan --keep-code` 写出的 `<scan dir>/code/`（服务以非 `none` 级别运行时，`start_scan` 会自动开启 `--keep-code`）。代码访问仅在 jar 的字节与已发布产物匹配（`identical`、`repackaged` 或 `same-artifact`）时，才将其视为公开库代码；未能核对的扫描（`--offline`、未同步数据集时的 `--lookup=local` 或查询失败）会在 `masked` 级别对这类 jar 脱敏并在 `library` 级别拒绝读取，而不是将其当作公开库暴露。在 `--code-access masked` 下打开没有代码库的旧扫描结果时，服务会隐去调用链和入口类名，避免未脱敏的名称外泄。

- **本地事实（`get_facts`）**：在本地直接对代码库运行固定谓词，不向客户端暴露敏感原文：`shiro_cipher_key` 检查配置或代码中设置的 Shiro remember-me 密钥是否命中 22 个常见公开默认密钥（只报 `found` 与 `matches_public_key`，绝不输出密钥字节）；`log4j_lookups` 检查配置里的 `log4j2.formatMsgNoLookups` / `%m{nolookups}`（同时注明 JVM 启动参数与环境变量不在交付包内）；`jackson_default_typing` 检查 `ObjectMapper.enableDefaultTyping` / `activateDefaultTyping`；`fastjson_autotype` 检查 `ParserConfig.setAutoTypeSupport` 并只报 `addAccept` 调用次数，不暴露允许列表前缀。
- **审阅记录（`record_review` / `list_reviews`）**：以原子追加的方式存放在 `<scan dir>/reviews.json`（`format: 1`）。结论为 `yes` 或 `no` 时，必须至少提供一条在本次扫描中存在、且当前访问级别允许查看的证据（`{class, method[, descriptor, at]}`、`{fact}` 或 `{resource, line}`）。磁盘上保存还原后的真实名称，在 `masked` 服务返回时重新脱敏并隐藏还原后的说明文字。审阅从不改动 binwitness 的可达性标签或发现计数，`list_reviews` 和 `get_vulnerability` 都会将审阅单独列出。
- **披露日志（`<scan dir>/disclosures.jsonl`）**：每当 `get_chain`、`get_class`、`get_method`、`list_resources`、`read_resource` 或 `get_facts` 返回了代码、资源或事实时，在本地追加一行 JSONL，记录 UTC 时间（`time`）、工具名（`tool`）、本次生效级别（`access`）与服务级别（`server_access`）、按真实名称记下的披露条目（`items`：类、方法、资源路径或事实编号），以及返回字符数（`characters`）。该文件只留本地，从不对外发送。

每个关于结果的回答都以 `coverage` 开头：是否每次查询都成功、哪些没识别或没查、哪些查询被关闭、各数据源及其日期、做扫描的和提供服务的 binwitness 版本。它还写明结果说明不了什么：没有发现的组件，只表示截至数据日期所用数据中没有针对它的公告，不能证明它没有缺陷；发现的可达性标注只回答应用的类能否调用到受影响的类，并写明依据和不覆盖的内容（`coverage.reachability`，其中 `completeness` 统计未分析的对数、修复提交没读全的对数、有目标或应用没被搜索的对数，以及读不了的类文件和其他文件数）：未发现路径不能证明缺陷不可利用。影响几个组件的最严重发现，写明可达性答案是对哪个组件说的（`reachability_component`）。升级计划另外写明：不检查与应用的兼容性；Maven 依赖的版本常由 BOM 或父 POM 决定；npm 包可能是依赖的依赖。候选作为待复核的线索给出，不计入发现，并附上助手对其做初步判断时要核对的要点。列表分页，文件位置只给计数，要求时才列出，以免撑满助手的上下文。

## 哪些信息会离开你的机器

binwitness 会向公共服务发送以下内容：

- jar 的 SHA-1 哈希；可能是拷入的库的 JavaScript 文件的 SHA-256 哈希（项目自己的普通源码和构建配置不查询）
- 组件坐标和版本
- CVE 编号
- 计算升级建议时，有漏洞的包的名称：发给 OSV 以取其全部公告，发给 Maven Central、`--maven-repo` 仓库、npm registry 或 PyPI 以取其已发布版本
- 计算[可达性](#可达性)时，发现的公告所引用的 GitHub 提交和拉取请求，用来读出每个修复改动了哪些类，本地 `fixes` 数据集里有本版本读法的除外。这些是取自公告的公开地址，不发送交付物的任何代码。`--no-reachability` 可关闭
- 仅在开启 `--class-search` 时：为其他方式都认不出的每个 jar 发送一个完整类名，并查询其文件名和 manifest 提示的坐标。`--first-party-group` 前缀下的类从不发送。未识别的 jar 可能是私有代码，其类名可能暴露包名，介意的话不要开启这个选项。

不会上传任何文件内容。自有 jar 不做查询。使用 `--maven-mirror` 时，对中央仓文件的请求改发给镜像，镜像的运营方能看到你查了哪些坐标。`--maven-repo` 仓库的运营方同样能看到向它查询的坐标。使用 `--lookup local` 时不发送任何内容。MCP 服务对外发往公共服务的，只是它所运行的扫描和工具发送的内容；代码、资源、本地事实与审阅工具全部只在本地读取 `<scan dir>/code/`，不发任何网络请求。但 MCP 服务返回**给所连接 MCP 客户端**（进而可能进入该客户端调用的模型服务）的内容取决于 `--code-access` 选项（默认 `none`，不返回任何字节码或配置），每次代码、资源或事实的返回都会记在本地 `<scan dir>/disclosures.jsonl` 里。`binwitness db sync` 只下载公开数据集，不发送任何与你的文件有关的信息。要在不联网的机器上扫描，从联网的机器上拷贝数据集目录，需要的话再拷贝响应缓存（`--cache-dir`，默认 `~/.cache/binwitness`）。

| 服务 | 用途 |
|---|---|
| [deps.dev](https://deps.dev) | jar 哈希查坐标；许可证 |
| [Maven Central](https://central.sonatype.com) | 哈希搜索兜底；发布的校验和；POM 中的许可证和依赖；`--class-search`；升级建议的版本列表；`crosscheck` 查 groupId 下的模块；候选用的判断迁移和打包方式的 POM、其他模块 jar 的文件目录 |
| 用 `--maven-repo` 指定的仓库 | 中央仓没有的版本的校验和、jar 目录、POM 中的许可证和依赖、版本列表 |
| [OSV.dev](https://osv.dev) | 漏洞（GitHub 安全公告及其他来源）；升级建议所需的有漏洞的包的全部公告 |
| [npm registry](https://www.npmjs.com) | 升级建议所需的有漏洞的 npm 包的已发布版本；JavaScript 文件匹配到的包的已发布版本 |
| [PyPI](https://pypi.org) | 升级建议所需的有漏洞的 Python 包的已发布版本 |
| [jsDelivr](https://www.jsdelivr.com) | JavaScript 文件哈希；匹配版本前后相邻版本的文件列表 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 已知被利用标记 |
| [OSV 数据存储桶](https://google.github.io/osv.dev/data/) | OSV 数据集的 `db sync` |
| [ghcr.io](https://github.com/aquasecurity/trivy-java-db) | Maven Central 哈希索引的 `db sync` |
| [Maven Central 索引](https://repo1.maven.org/maven2/.index/) | `db sync`：哈希索引的每周新增 |
| [NVD 数据源](https://nvd.nist.gov/vuln/data-feeds) | `nvd` 数据集的 `db sync` |
| [Spring 安全公告](https://spring.io/security) | `spring` 数据集的 `db sync` |
| [cvelistV5](https://github.com/CVEProject/cvelistV5) | `cvelist` 数据集的 `db sync`：从 github.com 取快照和改动，从 raw.githubusercontent.com 逐条取记录 |
| [GitHub 提交](https://github.com) | `fixes` 数据集的 `db sync`：候选的记录或 Tomcat 安全页所引用的每个提交的 diff；扫描时为可达性取发现的公告所引用的每个提交或拉取请求的 diff |
| [Apache Tomcat 安全页](https://tomcat.apache.org/security.html) | `fixes` 数据集的 `db sync`：每个 CVE 列出的提交 |
| [GitHub 安全公告](https://github.com/advisories) | 仅 `crosscheck` |

## 局限

以下限制是有意为之，依赖结果之前请先读一遍：

- **本地匹配使用 binwitness 自己的版本排序**。本地数据集中的公告版本范围由 binwitness 实现的 Maven 和 semver 排序判断，在线 API 用的是 OSV 自己的实现。同一版本上的事件按 `fixed`、`introduced`、`last_affected` 的顺序处理。`limit` 给出的有限上界不含端点。Maven 版本中的 `Final`、`GA`、`RELEASE` 算作填充，`a`、`b`、`m` 只有紧接数字时才表示预发布阶段。不常见的版本字符串在线上可能有不同的比较结果。
- **漏洞覆盖范围就是 OSV 的覆盖范围**。没有指明包的公告（GitHub "unreviewed"、只有 CPE 的 NVD 记录）无法匹配到组件，至多成为能学到 CPE 或产品名的组件的[候选](#nvd-候选)。不查询厂商私有漏洞库和各国的国家漏洞库。漏洞数应视为下限。拿 `crosscheck` 去核对商业工具的输出，是了解这类数据库能补充多少的实用办法。
- **候选读的是记录的字面**。记录的正文和字段是按字面匹配的，并不理解其含义，已知有几种读法会出错。语言只从描述里读，不读 CNA 记录给出的包名或仓库地址；小写的语言名只在绑定列表里才算。写得像类名、其实不是 Java 类的名字（TLS 消息、原生函数）会被当成 jar 里缺的类：上文那份约 1,100 个 jar 的交付物里，两条记录落在 netty-tcnative 各构建上的 8 个组件对因此被标出，而记录点名的正是这个包。修复改动的类在较早的版本里可能叫别的名字，所以旧版本上的组件对可能被标出，缺陷却在；修复没改 Java 代码的什么也不标；合并了许多改动的提交会整个被当作修复来读。反过来，旧版本里类都在、但修复改动的那段代码还不存在时（hutool 的 `StrSplitter` 改用 `PatternFinder` 之前），或者记录没引用提交、除缺陷所在的类之外还点名了旧版本也有的类时（netty 的 `SslClientHelloHandler`，4.1.29 里还没有），组件对不会标出：不比较类的成员。
- **识别需要已发布的构件或声明**。私有构建、分叉版本，以及不带 `pom.properties` 的改包名副本会保持未识别，除非同一交付物里还有一份已识别的副本（或者 `--class-search` 找到了它）。只在其他仓库发布的版本（里程碑版、厂商自己的构建）要用 `--maven-repo` 才认得出。每个未识别的 jar 都写明原因，并给出 manifest 或文件名提示的身份（`hint`，未经核实）。shade 时没带上 `pom.properties` 的类认不出；binwitness 不做字节码或源码指纹。内容比对比较的是 CRC-32，能发现重新构建和一般修改，防不了蓄意伪造的碰撞。只含 manifest、许可证和 notice 的 jar（Spring Boot starter）在不同构件之间看起来都一样，从不按内容匹配，报告为不含代码。分类器 jar（`-linux-x86_64`）只与主构件比较。
- **升级建议只针对公告，不涉及兼容性**。它说明哪个已发布版本不在 OSV 中该包公告的影响范围内。应用换上它能否构建和运行、版本是否由 BOM、父 POM 或其他包决定，都不做评估，也不按可达性给发现排轻重。读取版本列表之后才发布的版本不在考虑之内。
- **可达性搜索的是类，不是方法**。一条链表示链上每个类都引用了下一个类，不表示有缺陷的方法被调用：应用调用了某个库类的一个方法，就到达了这个类的全部，并经它到达它引用的东西。所以路径远比对缺陷代码的调用常见：一个含 24 个 jar 的 Spring Web 应用里，7 个入口类到达了 10,224 个类中的 5,861 个。攻击者的输入能否到达代码、配置和环境是否满足缺陷的条件，完全不做判断；搜索不跟踪的情形列在[可达性](#可达性)里。修复没改 jar 里的任何类、公告也没点名任何类的发现，不做分析。只分析 Java。按方法搜索能收窄路径，是以后版本的方向。
- **可达性有几处已知缺口，留待以后的版本补上**。两个组件都含有同名的目标类时，到它的一步算在当前这条发现的组件上，不判断加载的是哪一份。即使 manifest 没有声明 `Multi-Release: true`，或运行环境会忽略相应条目，仍会读取 `META-INF/versions/` 下的类和服务文件。服务文件里点名的类，名字含组合用字符或 `$` 以外的货币符号时，这里不算点名，Java 却会加载它。1.3.0 之前同步的 `nvd` 数据集里的记录，在被 1.3.0 及以后版本的同步重新写入（NVD 改动它时）之前，可能缺少 NVD 标为补丁的拉取请求；`binwitness db sync nvd --full` 重新下载整个数据集（约 235 MB）后全部重写。[NVD 候选](#nvd-候选)按 `fixes` 数据集现有的内容取修复改动的类：在 `db sync fixes` 重新读过较早版本读的提交之前，diff 里有加引号路径的，可能还沿用那个版本错误的读法。
- **前端打包产物是不透明的**。webpack 或 rollup 合并进 chunk 的代码无法按哈希匹配。请把锁文件，或构建时用的 `node_modules`，随打包产物一起交付。文件头注释只能覆盖一部分。认出的打包产物单独计数（`bundled_scripts`），不当作未知的库。
- **生态：Java（Maven）、JavaScript（npm）和 Python（PyPI）**。操作系统软件包、Go、.NET 和原生库不在范围内；镜像的操作系统层请用 Trivy 或 Syft。这些生态的依赖文件会在警告中点名。JDK/JRE 运行时 jar 会跳过。
- **Python 只看包，不看文件**。包是什么，以锁文件、requirements 文件或安装时留下的元数据为准（`declared`）：不把已安装的文件与发布的比对，也认不出拷进项目里的代码。Python 包不查 NVD 候选，其发现不分析可达性。没有标明自有包的选项：私有包若和别的包一样列着，也会按名称和版本查询。
- **依赖关系图只反映 POM 的声明**。父 POM 或 profile 里加的依赖不追，构建在 POM 之外解析出的东西（Gradle 模块元数据、shade）也不追。groupId 交给 POM 自己没定义的属性的，只有在一起交付的 jar 里恰好一个有该 artifactId 时才按 artifactId 连上。散放在被扫描目录里的 jar 算作一起交付，所以一个目录里放了几个应用时，会跨应用连线。使用 `--lookup local` 或 `--offline` 时，已发布的 POM 只从缓存里读。npm 包和 Python 包没有依赖边；有发现的 npm 包由谁带入，在图之外[单独给出](#npm-包由谁带入)。
- **非常规许可证需要人工判断**。单独列出的多个许可证按任选其一理解。单条声明有未解析的文本或括号不配对时，按全文能识别出的许可证中最严格的一类归类，无法识别时归为 `unknown`。
- **扫描速度取决于网络**。冷缓存扫描几乎全部时间都在等待查询：含 190 个 jar 的 war 约需三分钟，上千个 jar 的交付物约需一刻钟。10 秒内建不起来的连接、卡住 30 秒的请求（包括域名解析）都会放弃并重试。`--class-search` 依赖的 Maven Central 搜索服务会把部分请求压上最长一分钟才回答，binwitness 对它最多同时发两个请求，8 秒没有回答就重发。用缓存重跑只需几秒，为一个交付物查过的常见库，扫下一个交付物时已在缓存中。
- **在线服务可能宕机或限流**。查询失败会退避重试约一分钟，之后记为警告，扫描不会因此整体失败。此时结果标为 `INCOMPLETE`，`--fail-on` 以状态码 4 而不是 0 退出。
- **脱敏只是重命名，不是匿名化**。`--code-access masked` 会替换应用标识符、字符串、大数字、字节数组初始化和非框架配置键，但类之间的调用结构、控制流以及对公开库 API 的调用方式本身仍会透露应用在做什么。
- **基于规则的脱敏可能漏掉拆分或运行时拼装的秘密**。由多个小整数、字符编码、白名单里的短常量或在运行时拼接出来的凭据或内部值，可能绕过字节码和配置规则直接出现在输出里。
- **`masked` 模式会比看原始代码损失精度**。拿掉业务命名、字符串字面量和配置值之后，助手能用来判断外部输入能否到达缺陷点、防护条件是否成立的上下文变少，更容易判断偏差，或者只能记下 `unsure`。
- **公开 Shiro 密钥清单很短，“未在列表中”不等于安全**。`get_facts` 的 `shiro_cipher_key` 只比对 22 个广为流传的公开密钥；自定义但已泄露、硬编码在共享仓库里或熵很低的密钥会报告 `matches_public_key: false`，这不能说明密钥安全。
- **审阅记录只是模型的判断，不是 binwitness 的结论**。即便附带了经过核验的字节码、配置行号或事实编号，`record_review` 记下的依然是助手的意见，可能出错；审阅从不改变 binwitness 的发现数量或可达性标签。

## 版本约定

从 1.0.0 起，binwitness 对脚本、CI 任务和 MCP 客户端依赖的部分遵循[语义化版本](https://semver.org/lang/zh-CN/)：命令行的命令、选项和退出状态码；扫描写出的文件、`binwitness.json` 的字段和各 CSV 文件的列；数据集名称；MCP 工具及其参数。次版本可以新增选项、字段、列和工具；只有主版本才会删除或改名，或改变其含义。较早的 1.x 版本写出的结果，后续任一 1.x 版本都能打开。

扫描发现了什么不在此约定之内。漏洞发现取决于扫描时 OSV 等来源的数据；候选怎样得出、怎样排除、怎样标记，任何版本都可能调整，因为它们是供复核的线索；发布说明会写明改了什么、为什么改。

## 开发

```
pip install -e ".[test,mcp]"
pytest
```

测试自己构造压缩包，网络调用由预设的响应回答，从不访问互联网。没装 SDK 时 MCP 测试自动跳过；其中一个测试通过 stdio 启动 `binwitness mcp` 并经由它跑一次扫描。

## 许可证

Apache-2.0
