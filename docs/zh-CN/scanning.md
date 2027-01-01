# 扫描

[README](../../README.zh-CN.md) · [English](../scanning.md) · **简体中文**

```
binwitness scan INPUT... -o OUTDIR [options]
```

输入名和发现位置共用能区分各输入的最短尾部路径，例如 `a/app.war`、`b/app.war`。`.` 用当前目录名表示。ZIP 条目路径在各平台上都使用 `/`。`node_modules`、`site-packages`、`requirements` 这些文件夹本身也可以作为输入。某个输入里没有任何 binwitness 能识别的内容时，会在警告里点名。

## 选项

| 选项 | 作用 |
|---|---|
| `--first-party-group com.acme` | 自有代码的 Maven groupId 前缀，按点号分隔的整段匹配，可重复。`io.net` 和 `io.net.` 都匹配 `io.net` 与 `io.net.app`，不匹配 `io.netty`。不做查询，单独列出。 |
| `--first-party-jar acme-` | 自有代码的 jar 文件名前缀，可重复。同一 jar 的任一文件名匹配即可。 |
| `--first-party-npm @acme/` | 自有 npm 包的名称前缀，可重复。不做查询，也不列为组件 |
| `--first-party-pypi acme-` | 自有 Python 包的名称前缀，用法相同。`acme_`、`acme.`、`Acme-` 是同一个前缀 |
| `--public-mirror 主机` | 这个主机上只有公开的包，锁文件和 requirements 文件里来自它的包全部查询。可重复。不写时，[不确定是否公开的名称不发送](network.md#来自自有包仓库的包) |
| `--public-npm 包名` | 这个 npm 包是公开的，不论从哪里取得都查询，例如项目旁边的 `.tgz`。`@acme/` 指整个 scope。可重复 |
| `--public-pypi 包名` | 用于 Python 包，写完整的包名，其余相同 |
| `--exclude GLOB` | 跳过某些位置，例如用 `*!/<registry/unrelated:*>` 跳过多镜像 tar 包中的某一个镜像。整个目录下的文件都会被该模式跳过时（`*/target/*`），这个目录根本不进入 |
| `--class-search` | 识别不带坐标的重新构建 jar（见[下文](#不带坐标的重新构建-jar--class-search)）。每个这样的 jar 会向 Maven Central 发送一个类名，并查询其名称提示的坐标，坐标只查[确知是公开的](network.md#不确定是否公开的-maven-名称) |
| `--maven-repo URL` | 另一个发布了 Maven Central 没有的版本的 Maven 仓库：里程碑仓库、厂商或贵公司自己的仓库。在中央仓之后按给出的顺序查询校验和、jar 目录和 POM 许可证。可重复 |
| `--product 厂商:产品:版本` | 交付的应用在 NVD 里是哪个产品：覆盖该版本的记录与发现分开列出。可重复。名字用 `binwitness products 关键字` 查。需要 `nvd` 数据集，见[应用本身](candidates.md#应用本身--product) |
| `--no-js` / `--no-licenses` / `--no-vulns` | 不查询随项目拷入的 JavaScript 文件 / 许可证 / 漏洞 |
| `--no-upgrades` | 不计算[升级建议](upgrades.md)（省掉每个有漏洞的包的公告查询和版本列表查询） |
| `--no-reachability` | 不搜索发现的[可达性](reachability.md)：每一对 Java 的都标 `not_analysed`（`turned_off`），不解析类文件，不取修复提交 |
| `--keep-code` | 在扫描结果旁写出本地代码库（`<out>/code/`），保存应用的类、配置文件和启动脚本、[脚本和页面](mcp.md#脚本和页面)、已发布库的 jar（合计不超过 512 MiB）、索引和确定性脱敏映射（`names.json`），供 MCP 后续查代码，所以可能和交付物一样大（不能与 `--no-reachability` 同用）。见[代码访问](mcp.md#代码访问) |
| `--fail-on high` | 发现该等级及以上的问题时以状态码 3 退出；没有发现、但扫描未能查全或什么都没找到时以状态码 4 退出（用于 CI）；见[下文](#--fail-on-的退出状态码) |
| `--fail-on-kev` | 对已知被利用（CISA KEV）的发现同样处理，不看等级；可与 `--fail-on` 同用，也可单独用 |
| `--fail-on-ignore-dev` | 配合 `--fail-on` 或 `--fail-on-kev`：只影响开发依赖的发现不计入。它们仍留在所有输出里，并标明。恶意包不论在哪都计入，因为它在安装时就会运行。范围不明的依赖照常计入 |
| `--accepted 文件` | 配合 `--fail-on` 或 `--fail-on-kev`：文件里[已接受的风险](gate.md#已接受的风险)不计入 |
| `--unpacker PROGRAM` | 指定 rar/7z 解压程序（`unrar`、`7z` 或 `bsdtar`），默认用 `PATH` 中找到的第一个 |
| `--lookup auto\|local\|online` | 由谁回答查询，见[本地数据集](datasets.md)。默认 `auto` |
| `--maven-mirror URL` | 从 Maven Central 的镜像获取中央仓文件（校验和、POM、jar 目录），适合离 Maven Central 较远的机器。哈希搜索和 deps.dev 仍访问各自的主机。镜像必须原样提供中央仓的文件并支持 `Range`，否则会下载整个 jar。结果会注明所用镜像（`options.mirrors`、`data_sources.online`） |
| `--offline` / `--max-age H` | 不联网，只用本地数据集和响应缓存 / 联网获取的漏洞数据超过 H 小时（默认 12）就重新获取 |
| `--workers N` | 并行查询数（默认 16）。Maven Central 搜索最多同时两个 |
| `--cache-dir DIR` / `--db-dir DIR` | 响应缓存（默认 `~/.cache/binwitness`，或 `$BINWITNESS_CACHE`）/ 本地数据集（见[本地数据集](datasets.md)） |

### `--fail-on` 的退出状态码

| 状态码 | 含义 |
|---|---|
| 0 | 没有达到该等级的发现，且识别出来的内容都查过 |
| 3 | 有达到该等级的发现 |
| 4 | 没有达到该等级的发现，但有查询失败、有文件或锁文件读不出来，或没有找到任何可查的内容 |

公告没有给出严重等级的发现（`UNKNOWN`）只在 `--fail-on low` 时计入。

完整的说明见 [CI 门禁](gate.md)：`--fail-on-kev`、已接受的风险、`gate.json`，以及 `binwitness compare` 的同一套门禁（只计入新增的和变严重的）。

状态码 0 只说明识别出来的内容。输入中的其他内容在错误输出里点名，不改变状态码，否则这类项目每次构建都会失败：没有严重等级的发现、[不读取的依赖文件](#不读取的依赖文件)、没写死版本的依赖、没能识别的 jar、版本无法确定的脚本、[其他来源的包](#其他来源的包)，以及 [requirements 文件](#requirements-文件)中不知道会带来什么的包。

有文件注定读不了时（例如测试目录里的 rar，而本机没有解压程序），状态码会一直是 4，用 `--exclude` 排除它即可。

## 识别依据

一个组件被识别出来，依据是以下四者之一，由强到弱：

- `exact`：文件与某个已发布构件逐字节相同
- `content`：其中每个条目都与已发布构件逐条对上
- `declared`：构件自己声明了坐标
- `trace`：库本身只剩下合并或打包进别处的代码，而这段代码写着自己的版本（见[残留的版本号](#残留的版本号)）

从不由文件名推断坐标。其余一律列为未识别，并附上它携带的线索。

### 残留的版本号

合并进别的 jar 又没带 `pom.properties` 的库，以及打包进脚本的库，没有自己的文件可比，也没有声明。但有些库在自己的代码里写着版本，binwitness 会读出来，包名改过的（`shaded.com.fasterxml.jackson`）也能读：

- jar 里：Jackson（`jackson-core`、`jackson-databind` 及其官方模块）、Jackson 1、Apache HttpComponents 4 和 5、OkHttp 2 至 4、fastjson
- 脚本里：angular（1.x）、axios、ckeditor4、d3、dompurify、elliptic、handlebars、highlight.js、jquery、jquery-ui、lodash、moment、pdfjs-dist、tinymce。已安装的包里，16 KB 以上的脚本也会读

光有一个版本号不算数，旁边还要有这个库特有的另一处特征。后续版本忘了改的版本号不采用（fastjson 1.2.77 至 1.2.80 写的仍是 1.2.76）；jar 里已经声明了同一版本的库，不再重复列出。

这是最弱的依据。它只说明文件里有这个版本的代码，不说明代码是完整的，也不说明没人改过：厂商可能修了漏洞却没改版本号，打包工具也会去掉用不到的部分。所以这类组件单独标出：摘要里另计数目，相关发现标 `[trace]`，升级建议注明 `known-by-a-trace`。`--fail-on` 照常算上这些发现。

### 重新打包与被修改的 jar

fat jar 构建常把依赖重新压缩：删掉目录条目、改写 manifest、时间戳也变了。文件哈希因此对不上，但代码并没有变。binwitness 读取已发布 jar 的中央目录（用 Range 请求只取文件末尾几 KB），逐条比较每个条目的 CRC-32 和大小。比较的结果有以下几种：

- `repackaged`：只有 manifest、jar 索引、签名或 `META-INF/maven` 下的 Maven 构建元数据不同
- `differs`：类或资源文件不同，并列出改动、新增和缺少的条目
- `inside-published`：打在另一个 jar 里，而外层 jar 与其发布件完全相同，那是上游自己放进去的

## 检查的内容

### Jar

适用于：任何 `.jar`，以及同样打包的插件和库（`.hpi`、`.jpi`、`.aar`、`.nar`、`.kar`、资源适配器 `.rar`），无论在顶层还是嵌在 fat jar、war、ear、zip、tar、镜像里。

按 SHA-1 查本地哈希索引（已安装时）；索引中没有的，依次查 deps.dev、Maven Central 搜索。

都查不到时，读 jar 自带的 `META-INF/maven/**/pom.properties`，先在 Maven Central、再在 `--maven-repo` 仓库中与该坐标下的发布件比对：发布的校验和一致判 `exact`，条目一致判 `content`。向 Maven Central 只查[确知是公开的](network.md#不确定是否公开的-maven-名称)名称和版本；其他的判 `declared`，除非 `--maven-repo` 仓库里有。

只有 `.sha1` 回答中含有 40 位十六进制摘要时才比对，支持 BSD 格式。

jar 里的 jar 和压缩包同样会打开。已识别的 jar 里有识别不出的 jar 时，它的包与外层 jar 相同的，算作该发布件的一部分；否则列为未识别。

### 哪份 `pom.properties` 是 jar 自己的

选择 `pom.properties` 时，会用同一 jar 的所有文件名比对，去掉扩展名后应为 `artifactId-version` 或 `artifactId-version-classifier`。多个声明匹配时，取 artifactId 最长的那个，artifactId 相同时优先取更长的版本号。

`--first-party-jar` 选中的 jar 只有一份声明，且文件名和自有 groupId 都对不上时，这份声明归入内嵌组件，jar 自身的坐标留空。

### war 与解开的 jar

war，以及 war 或 jar 解开后的文件夹，没有仓库能认出的哈希。它按自己带的 `pom.properties` 列出，有几份列几个，依据是 `declared`。只有一份、写的包又不能确知是公开的，那就是[应用本身](candidates.md#应用本身--product)，不算组件。没有写全 groupId、artifactId 和版本的，在警告里点名，并计为未读文件。

### 改名又 shade 了其他库的 jar

适用于：含多份 `pom.properties`、且都与文件名不对应的 jar（改过名，又 shade 了其他库）。

逐个拿声明的构件与该 jar 逐条比对，manifest 中提到的优先；发布件条目全部对上的那个就是这个 jar（`content`），其余视为包含在其中。

### 同一交付物中改名或重新压缩的副本

适用于：同一交付物中已识别 jar 的改名或重新压缩副本。

除 manifest、索引、签名和 Maven 构建元数据外，每个条目的 CRC-32 和大小都与已识别的 jar 相同：判 `content`，不发任何请求。

副本唯一的 `pom.properties` 与文件名对不上、又没能与发布件比对的（属于打进去的库，离线读取时），同样按此认定，除非那个已识别的 jar 正是它声明的构件的另一个版本。

副本的条目同时对上多个不同组件的（只改了版本号的几次发布），保持未识别，并在 `same_content_as` 中列出这些组件。

### 不带坐标的重新构建 jar：`--class-search`

适用于：以上都不满足的 jar（Gradle 构建、改名并重新压缩的），开启 `--class-search` 时。

候选依次来自三处：

1. 取 jar 主包下的一个类到 Maven Central 搜索，并按 manifest 或文件名提示的版本缩小范围。不确定有没有公开构件用过的版本[不发送](network.md#不确定是否公开的-maven-名称)，这时只按类名搜索，版本在本机比对；
2. 文件名和 manifest 提示的构件名，配上该包名以及同族已识别 jar 的 groupId（`spring-core` 旁边的 `spring-jcl`）；
3. 开启 `--maven-repo` 时，再取中央仓搜索为该类列出的构件，按提示的版本查。

只接受发布件条目与该 jar 对上的候选（`content`），提示本身从不直接采信。

### shade 过的 jar

Jar 里多出的 `pom.properties` 成为包含在该 jar 中的组件（`contained_in`），放在 jar 内某个子目录下的也算：Java agent 把自带的库放在那里（OpenTelemetry agent 的 `inst/META-INF/maven/…`），ehcache 的私有类路径也是。jar 唯一的 `pom.properties` 在以下情况下也这样处理：jar 的名字没有提到它，并且该构件的发布条目大半缺失（guice 只带有 cglib 的），或 jar 自有的条目比该构件还多（把整个压缩库打进去的数据库驱动）。

合并 jar 时不加检查的构建，可能把一个库的两个版本都放进同一个 jar，每个文件列两次。列为组件的是排在后面的那个版本，因为 Java 加载的是后一份。这样的库会在警告里点名，`merged_in_two_versions` 列出每个库的 `version`、`other_versions` 和所在的 jar。其他版本不查漏洞；只有它们才有的类仍留在 jar 里，所以应当在构建中排除旧版本。

### 合集构件

`netty-all` 这类合集构件按 `META-INF/io.netty.versions.properties` 中的模块清单展开。漏洞公告登记在模块名下，只按 `netty-all` 自己的名字查会全部漏掉。

### npm 锁文件

适用于：`package-lock.json`（v1-v3）、`yarn.lock`（classic 和 berry）、`pnpm-lock.yaml`。

读取锁文件列出的包；锁文件记录了 dev/runtime 范围的，一并保留（npm、pnpm）。

yarn 的锁文件不记录范围，改为从旁边的 `package.json` 和各工作区的 `package.json` 推出：`dependencies` 和 `optionalDependencies` 通向的包算 runtime，只有 `devDependencies` 通向的算 dev。`peerDependencies` 不算通向，因为 yarn 不会安装它们：库的 peer 若同时列在 `devDependencies` 里，算 dev。根 `package.json` 的 `resolutions` 会照着走，只针对某个包的（`express/qs`）也一样。整个项目都读到了，才会把包判为 dev。以下情况范围仍为不明：没有根 `package.json`；分不清是哪一份的包；缺了某个工作区，或锁文件与 `package.json` 已经对不上时，除 runtime 以外的所有包。yarn 2 以后会给某些包另加要求（`packageExtensions`），锁文件里不作标记，只因此才需要的包可能被判为 dev。

pnpm 9 起不再逐包写明范围，改为从各 importer 的依赖一路推出；pnpm 为运行自身而安装的包算 dev。

别名（`name@npm:other@1.0.0`）按实际安装的包命名。

不是从包仓库装的包，见[其他来源的包](#其他来源的包)。

读到了、但里面没有任何包仓库的包的锁文件，列在 `lockfiles_without_packages` 里：它的项目不用任何包。最后一个包也去掉了时，[`compare`](comparing.md) 以它为准。

`node_modules` 里只认 npm 自己的 `node_modules/.package-lock.json`：各个包随发布带的锁文件从未被安装。jar 里的锁文件也不读：它说的是 jar 自带的脚本，这些脚本本身会[查询或点名](#随项目拷入的-javascript-文件)。war 里的锁文件照读。

### 已安装的 npm 包

适用于：`node_modules/**/package.json`。

读取的是已安装的包。范围由它所属项目的锁文件说明：与那个 `node_modules` 同目录的，或者在上层、且根 `package.json` 把该目录列为工作区的。没有列出它的锁文件时，范围不明。

### npm 归档包

适用于：`.tgz`、`.tar.gz` 或 `.tar` 里的 `package/package.json`，归档叫什么名字都可以，也就是 `npm pack` 打出来的、包仓库、镜像或 yarn 离线缓存里存放的那种。

这样的包列为组件。以下几种不列：标了 `private` 的；没写版本的；输入里另有它的项目的，它就是从那里打包出来的。自家的包用 `--first-party-npm` 或 `--first-party-pypi` 指明。

### requirements 文件

适用于：`requirements*.txt`、`*requirements.txt` 和 `requirements/*.txt`，以及用简称的（`reqs.txt`、`dev-req.txt`、`requirement.txt`、`reqs/*.txt`）；简称的文件如果内容是文章而不是依赖清单，就不读。同样的名字以 `.lock` 结尾的也算，Rye 的锁文件就这样叫（`requirements.lock`、`requirements-dev.lock`），Helm chart 的锁文件除外；Pex、Pants 的锁文件用了这个名字时不读，结果里会说明没读。`requirements/` 下各级文件夹里的 `.txt` 也算（`requirements/prod/base.txt`），列系统软件包的除外（`requirements/apt-packages.txt`）；单独作为输入给出的 `.txt`，不论叫什么名字，只要内容是依赖清单就读。

读取写死版本（`==`）的依赖，范围不明。没写死版本的，在警告里计数，并列入 `unpinned_requirements`：装的是哪个版本无从得知，所以不当作组件；pip 不接受的写法（`django 3.2.0`，漏了 `==`）和版本留待填入的（`django==${DJANGO_VERSION}`）也在其中。写的是地址的（`name @ https://...`，或单独一个 URL、路径），按[其他来源的包](#其他来源的包)处理。

约束文件（`-c`）里写明版本的包一律列出，不管有没有哪条依赖要它：它可能是别的包带进来的。其中写的版本范围不算依赖。

用 `-r` 或 `-c` 引入的文件，只要在输入里、至少一半的行是依赖写法，不论叫什么名字都读。它写的索引选项（`--index-url` 等）对一起引入的所有文件都有效，与 `pip` 相同。只在输入里找：归档里的文件引入的，在同一个归档里找；镜像里的，在最后一层留下的文件里找。绝对路径从镜像、归档或目录的顶层算起。输入以外的文件一律不读，结果里也看不出那里有没有这个文件。符号链接与其他文件一样跟随。

找不到的、内容不是依赖清单的、超出上限的，在警告里点名，扫描结果为 `INCOMPLETE`。上限是单个文件 16 MiB，合计 64 MiB、1000 个文件，逐层引入最多 20 步。这时其他文件里的包怎样处理，见[来自自有包仓库的包](network.md#来自自有包仓库的包)。

这类文件可能只写了项目自己直接用的包，`pip` 会把它们所需的其他包一并装上，而装的是哪个版本没有任何文件写明。binwitness 向 PyPI 查询文件中各个包在任何系统上都必需的包，把项目的文件和环境里都没有的列入 [`missing_dependencies`](#不读取的依赖文件)。要查到这些包，请扫描安装好的环境，或一份写全了的清单（`pip freeze`、`pip-compile`、`uv pip compile`）。缺少的包自己又会带来什么，不再提示。

带哈希的文件，以及 `pip-compile` 或 `uv` 生成的文件，内容是全的，不查，除非文件写明略去了一些包（`--no-deps`、`--no-emit-package`、`--prune`）；用于开发、测试或文档的文件和约束文件也不查。版本只写在约束文件里的包，按那个版本查。

PyPI 没有回答，或使用 `--offline` 而缓存里没有答案时，`INCOMPLETE` 一行写明有多少个包不知道会带来什么（`requirements_not_looked_up`）。使用 `--no-vulns`、PyPI 上没有这个包，或包太旧、PyPI 没有写明它需要什么时，不作提示。

### Python 锁文件

适用于：`poetry.lock`、`uv.lock`、`pdm.lock`、`Pipfile.lock`、`pylock.toml`（含 `pylock.<名字>.toml`）。

读取文件列出的包；文件能说明 dev/runtime 范围的，一并保留：

- Pipenv：看 `default` 和 `develop`
- pdm：看 `dev` 组
- Poetry：除 `main` 外的组都算 dev，这是 Poetry 对依赖组的定义，名叫 `prod` 的组也不例外
- uv：项目的依赖和 extras 通向的包算 runtime，只有依赖组通向的算 dev

不是从包仓库装的包，见[其他来源的包](#其他来源的包)。

除 `Pipfile.lock` 外都是 TOML，需要 Python 3.11 以上或装了 `tomli`；两样都没有时，警告里写明该文件没读。

### 已安装的 Python 包

适用于：`*.dist-info/METADATA`、`site-packages` 或 `dist-packages` 里的 `*.egg-info`、egg（`.egg` 目录或 zip）、`.whl` 文件，以及源码包。

读取的是目录或镜像里已安装的 Python 包，范围由与其环境同目录或在环境内的锁文件说明（`app/.venv` 看 `app/poetry.lock`），没有则不明。

conda 的包记着构建它的文件夹，仍按已安装的版本当作普通的包列出；`pip freeze` 把它写成这样的地址时（`numpy @ file:///croot/numpy_.../work`），版本以环境里装着的为准。

源码包（`PyYAML-5.1.tar.gz` 或 zip）不论是否解开，都读它唯一那个文件夹里的 `PKG-INFO`；文件夹名要与 `PKG-INFO` 写明的名称和版本相符。

Python 自带的 `ensurepip` 里有 pip 和 setuptools 的 wheel，也会列出：只有换新版 Python 才会变。

Linux 发行版装在 `/usr/lib` 下的不报告：发行版给它们打补丁时不改版本号，而公告是按版本号判断的。警告里给出数目，`distribution_packages` 列出是哪些。

同一版本可以有几种写法（`0.14` 和 `0.14.0`），只算一个组件，写法以已安装的包为准，其次是锁文件，最后是 requirements 文件。

### 其他来源的包

适用于：上面的 npm 和 Python 文件。它们除了写包仓库里的版本，也可以写一个地址。

| 包的来源 | 在结果里 |
|---|---|
| 单独地址上或项目旁边的归档（`https://cdn.sheetjs.com/...tgz`、`file:lib-1.2.0.tgz`、wheel），或附在 GitHub release 上的文件 | 和其他组件一样，按写明的名称和版本列出。来自项目旁边的，[名称确知是公开的](network.md#来自自有包仓库的包)才查询 |
| 代码仓库（`git+https://...`、`github:owner/lib`），或 GitHub、GitLab、Bitbucket 由仓库生成的归档 | 不列为组件：分叉的名称和版本由它自己说了算，包仓库里同名包的公告对它未必成立。在警告里点名，并列入 `outside_registry` |
| 没写明版本的归档（npm 6 及以前只写地址） | 不列为组件，在警告里点名，并列入 `outside_registry` |
| 文件夹、工作区或链接 | 不列为组件，也不警告：它是项目自己的一部分。只列入 `from_a_folder`，供 [`compare`](comparing.md) 使用 |

这种条目没写的版本，由已安装的那份或项目的其他文件写明时，那个版本列为组件，警告里不再点名这一条，只把它列入 `version_from_elsewhere`，供 [`compare`](comparing.md) 使用：那一份未必就是这个文件会装上的。

私有包仓库和镜像也算包仓库。主机不确定是公共的，来自它的包里只查询[确知是公开的名称](network.md#来自自有包仓库的包)。

警告里不出现任何地址；[`introduced_by`](output.md#包由谁带入) 里的地址去掉用户名、密码和查询串。

### 随项目拷入的 JavaScript 文件

适用于：随项目拷入的 `.js` 文件。`node_modules` 里的包，只有交付时缺了 `package.json`（有的产品发布时会删掉）才按这里的办法查；有 `package.json` 的，列出的是[包本身](#已安装的-npm-包)。

脚本凭与某个 npm 发布版中的文件逐字节相同来识别（jsDelivr）。哈希索引可能返回 npm 发布版或 GitHub 标签。遇到标签时，先核对对应 npm 发布版中的文件。

只有换行符与发布的文件不同（例如在 Windows 上检出），而且旁边还有迹象指向那个包时，按同一个文件处理：路径或文件头注释里有它的名字，同一处有它的其他文件，或者锁文件要求了它。证据的 `method` 会写明这一点，`script_files` 里记的仍是交付文件自己的哈希。这些迹象都没有，就留在未匹配里，那个包写在 `same_as`。

同一个文件出现在多个版本里时，哈希索引也只报其中一个版本，所以只有前后相邻的版本里没有这个文件，或者交付物里的锁文件、已安装的包、文件上方最近的 `package.json`（如 Node.js 官方镜像里 `/opt/yarn-v1.22.19` 的那份）写明的版本恰好含有这个文件时，才采用这个版本。否则把文件和查到含有它的版本列入 `scripts_without_version`，不生成组件，也不挂漏洞。相邻版本超过 150 MB、jsDelivr 列不出其中文件时也这样处理，除非文件自己写明了版本。

索引对每个文件也只报一个包，而一个库的副本往往被很多包带着发布。文件归哪个包，按它周围的情况逐处判断：

- 路径里写着包名的（`webjars/<包名>/<版本>/`、`node_modules/<包名>/`）先核对那个包，再核对文件头注释自称的版本；那个发布版里有这个文件，就归它。
- 某个包只在示例、测试、文档或它带着的别家库里有这个文件，就不归这个包，除非路径里有它的名字、上层锁文件要求了它，或者旁边还有它的其他文件。
- 某个包把文件放在存放别家库的目录里（`vendor/`、`third-party/`、`bower_components/`），而文件头写的是另一个库，就不归这个包。放在 `lib/` 里的，还要文件名也是那个库的名字。
- 文件头注释只讲一个库、没有提到别的库，文件名也是这个库的名字，就按这个库的副本判 `declared`。npm 上没有这个版本也一样，旁边有索引所报那个包的其他文件也一样：整个拷进来的 slickgrid 2.4.38 里就有 jQuery UI 1.11.3。`method` 会写明。
- 文件头写明是 jQuery UI 或 Bootstrap 的一个部件的（`jQuery UI Dialog 1.7.2`、`bootstrap-tooltip.js v2.3.1`），按那个版本的 `jquery-ui`、`bootstrap` 判 `declared`。

这时的版本取注释里写的。有少数发布版，文件里写的还是上一个版本号，它们的副本会按上一个版本号列出。

任何发布版里都没有的文件，按文件头注释识别为 `declared`，条件是 npm 上有这个名字和版本，而且那个发布版里有同名文件；由几个库合并成的脚本，第一处带版本的注释说的是其中一个，只要求那个发布版存在。npm 从来没有的发布版（如 jQuery 1.8.0），注释和库自己代码里的[版本号](#残留的版本号)一致时，也判 `declared`。注释只写了版本时，用文件自己的名字去试，但 `1.0`、`2.0.0` 这类谁都可能用的版本除外。`0.0.0` 是没填的占位，不算版本。不满足的仍算未匹配，`script_hints` 写明它自称什么（`says`），或者哪个包有相同的文件（`same_as`）；摘要列出前几个。

从文件、路径或注释里读出的名字，只有在 binwitness 自带的公开包名单里、或者索引在这次扫描里答出来过的才采用。其余的可能是项目自己的，[不拿去查](network.md)，只留在 `says` 里。

构建配置（`*.config.js`、`.eslintrc.js`）以及 `src/`、`scripts/`、`tests/` 下的普通源码（不在资源或库目录里，没有许可证注释、UMD 包装，也未压缩）属于项目自己，不查询（`project_scripts`）。

与所在项目自己的某个发布版本相同的文件也归入这一项：离它最近的上级 `package.json` 写着同一个包名，版本号却是 npm 上没有的，而且文件名和文件开头都没有写明所对应的那个发布版本（`jquery-3.4.1.min.js` 写明了，仍算 jQuery）。这类文件不算组件。

公开发布的 jar 里的脚本（WebJars、swagger-ui 或 druid 的页面）同样查询。在里面查到的库算作这个 jar 的一部分：`contained_in` 写明在哪个 jar 里，与合并进 jar 的库一样。WebJars 里查到的往往就是 jar 名所指的那个库，这时会列出两条，因为多数公告只写 npm 包名（写 `select2`，不写 `org.webjars:select2`）。jar 里查不到的脚本属于这个 jar 自己，计入 `summary.scripts_in_published_jars`，只列在 `unmatched_library_scripts` 里。带 `BOOT-INF` 或 `WEB-INF` 的 jar 是应用，哪怕它公开发布过，其中的脚本也按交付物自己的脚本处理。每个脚本首次都要查询一次，带几百个脚本的 jar 首次扫描会多花一两分钟；`--no-js` 不查任何脚本。

查不到的文件中，打包工具产物（webpack、Vite、Parcel 的 chunk）列入 `bundled_scripts`，其余列入 `unmatched_scripts`。没能查询的（jsDelivr 没有回应，或没有去问）也在 `unmatched_scripts` 里，另外单独列在 `scripts_not_looked_up`。`packed_scripts` 列出所有可能打包进了别的库的脚本，连同各自的 SHA-256：上面这些打包产物、压缩过的脚本，以及文件头注释写着是某一个库、实际不止一个库的脚本。

这类脚本里完整有什么，只能从构建它的锁文件或 `node_modules` 得知；没有这两样时，只列得出[自己写着版本](#残留的版本号)的库。旁边和上层都没有这两样、它也不是某个库自带的，表格、SBOM 和 `--fail-on` 会写明它的内容不完全清楚。脚本在归档包里时，归档包所在的文件夹及其上层也算它的上层。

### 扩展名看不出格式的文件

适用于：扩展名看不出格式的文件（`app.bin`、`plugin.dat`）。

看文件头：自带类文件的 zip 按 jar 检查；其他 zip、tar（含 gzip、bzip2、xz 或 lzma 压缩的）、rar 和 7z 压缩包，以及 Electron 的 `.asar` 会被打开；VS Code 那样的 `node_modules.asar` 按 `node_modules` 处理。尾部附有 zip 的程序同样会打开，例如可直接执行的 Spring Boot jar、包装成 `.exe` 的 jar。

用其他方式压缩的（zstd、lz4、lzip、`compress`），或在外面又压了一层的（`app.jar.gz`），在警告里点名，并计为未读文件。

浏览器和编辑器的扩展（`.xpi`、`.crx`、`.vsix`）也会打开。

### 系统安装包、安装程序和磁盘映像

适用于：`.deb`、`.rpm`、`.msi`、`.msix`、`.cab`、`.iso`、`.dmg`、`.apk`、`.aab`、`.ipa`、`.appimage`、`.flatpak` 文件，看文件头属于这几类的文件，以及用 NSIS、Inno Setup 或 7-Zip 制作的 Windows 安装程序。

这些文件不会打开，每个都在警告里点名，并计为未读文件，`--fail-on` 因此返回 4。请先解包（`dpkg-deb -x`、`rpm2cpio`、`7z x`）或安装，再扫描得到的目录。

PyInstaller 打成单个文件的程序也这样处理，请扫描构建它的那个环境。[其他单文件程序](limitations.md#单文件程序)与普通程序分不出来。

### 容器镜像

支持 `docker save` 的 tar 包和 OCI 镜像布局（打成 tar 或解开成目录均可），多平台镜像的每个平台分别检查，以 tar 包里实际带有的平台为准（`docker save` 会提到它没有打包的平台）。按顺序叠加各层，包括 whiteout 删除标记，所以只检查最终镜像中存在的文件。

操作系统的软件包不在范围内，摘要里有一行 `OUT OF SCOPE` 写明，`binwitness.json` 的 `images` 列出这些镜像。要查这些软件包，请用 Trivy 或 Syft。

JDK/JRE 安装目录（`bin/java` 或 `lib/modules` 旁边有 `release` 文件的目录，或名字符合惯例的目录）里，运行时自己的 jar（`rt.jar`、`tools.jar`）会跳过并计数。其他 jar 照常查询，因为常有人往里面添加库（`jre/lib/ext/bcprov-jdk15on-1.60.jar`）：识别不出的列为未识别；只有里面全是 Java 自己的类（`sun.*`、`com.sun.*` 之类）时，才与运行时自己的一起计数。

### 目录与压缩包

目录输入会跟随其中的符号链接；指回已遍历目录的链接不会重复进入。

压缩包里的链接，目标也在包内的不提示，因为目标本身会读到。代表组件、目标却不在包内的链接（jar、锁文件、`node_modules` 里的包）计为未读文件，目录里和容器最终镜像里失效的这类链接也一样。其余找不到目标的合成一条警告，镜像里的不提示。以 `node_modules` 或 `site-packages` 为名链接到的目录，以及作为 `node_modules` 里的包链接到的目录，按安装好的包读取。仓库自己的文件夹除外：`package.json`、`pnpm-workspace.yaml` 或 `lerna.json` 声明的工作区，`package.json` 写了 `"private": true` 的文件夹，以及自带锁文件或 `node_modules`、又没有 `package.json` 按位置要它的文件夹（`npm link` 建的就是这种）。

大于 16 MB 的条目先写入临时文件再读取，不整个放进内存；解压后膨胀一百倍以上的条目视为解压炸弹跳过。

所有被跳过的内容（失效的链接、读不了的压缩包、解压炸弹）都会列在警告中。不完整的压缩包也会列出：tar 会读取断口之前的部分；zip 的目录在文件末尾，断了就整个读不了。

构建缓存会跳过，并列入 `skipped_build_caches`：带 `CACHEDIR.TAG` 标记的目录（Cargo 的 `target/`）、`.next/cache`、`node_modules/.cache`、`.angular/cache`、`.parcel-cache` 等，以及 `apt-get update` 留在镜像里的软件包列表（`var/lib/apt/lists`）。Python 虚拟环境即使带有这个标记也会读取：uv 会给它建的每个环境都加上。

### 不读取的依赖文件

其他生态的依赖文件（`go.mod`、`Cargo.toml`、`Gemfile`、`composer.json`、`*.csproj`、`conanfile.txt`、`deno.json`、`MODULE.bazel` 等）会在警告和 `not_covered` 中点名，免得把不含这些依赖的结果当成没有问题。PHP 项目交付时没带 `composer.json` 的，以 Composer 写下的 `installed.json` 代为点名。

项目缺少 binwitness 用来读取版本的文件时，同样会点名：

- `pom.xml`、`build.gradle`、`build.gradle.kts`、`build.sbt` 或 `ivy.xml` 所要的库不在输入的 jar 之中。请先构建项目（`mvn package`、`gradle build`），再扫描带有依赖库的 war 或 jar；如果构建出的 jar 不含依赖库，就把它们复制到旁边（`mvn dependency:copy-dependencies`）。Gradle 脚本也可以与所在文件夹同名（`core/core.gradle`），用 `apply from:` 引入的脚本一并读取；算作库的是这些配置里的依赖：`api`、`implementation`、`compile`、`runtime`、`runtimeOnly`，以它们结尾的配置（`releaseImplementation`），以及 `shade`、`shadow`、`embed`、`include`、`bundle`；从名字看是给测试、基准测试、调试、示例或文档用的除外。自家的 jar 里带着 `pom.xml`、而其中所要的库大半没有随它一起来时，这个 jar 也会点名；装在另一个应用里、而那个应用又不含这个 jar 的库，不算随它来的。groupId 属于自有包的，或 Maven Central 上没有的，就是自家的 jar。离线扫描靠[哈希索引](datasets.md)判断 Central 上有没有；没装索引时，只有快照版本能确定是自家的。
- `package.json` 自己和所属工作区都没有 `package-lock.json`、`yarn.lock` 或 `pnpm-lock.yaml`，也没有 `node_modules`。`npm install --package-lock-only` 可以生成锁文件，其中的版本以运行当天为准。上层文件夹的锁文件或 `node_modules` 在两种情况下算数：那里的锁文件列出了这个项目（`pnpm-lock.yaml` 会列，`package-lock.json` 会列工作区和 `file:` 指向的文件夹），或项目所要的包在那里全都有、版本也符合它的要求。
- `pyproject.toml`、`setup.py`、`setup.cfg`、`Pipfile`、`environment.yml`、`pixi.toml` 或 `requirements.in` 旁边没有由它生成的锁文件。如果它必需的包在旁边（或 `requirements/` 里）的 requirements 文件中都有，或者在本文件夹或上层文件夹的某一个环境、某一份锁文件中都有（上层文件夹的还要版本符合它的要求），就不点名；可选依赖和开发依赖不作要求，只在部分系统或 Python 版本上才安装的（`tomli; python_version < "3.11"`）也不作要求；项目只有这类依赖时，有其中一个就算有。看不出它需要什么的（`setup.py` 运行时才算出依赖），旁边有锁文件或 requirements 文件就算有，只用于测试或文档的除外；源码包里 `setup.py` 算出的依赖，看其中的 `requires.txt`。

项目手头有的，也可能比它要用的少：改了 `package.json`、`pyproject.toml` 或 `Pipfile` 却没有重新生成锁文件，或只交付了 `node_modules` 的一部分，其余的打包进了脚本。项目必需的包，如果它自己和上层目录的锁文件、`node_modules` 里都没有它接受的版本，就按文件记在 `missing_dependencies` 里，附上要求的范围（来自某个地址的是 `null`），并列在摘要的 `MISSING` 一行；[requirements 文件](#requirements-文件)没写全的包也记在这里。Yarn 放在 `.yarn/cache` 和 `.yarn/unplugged` 里的，与 `node_modules` 同样算有。装在别的包自己的 `node_modules` 里的，是给那个包用的，不算有；项目自己有锁文件时，上层的锁文件也不算，除非这个项目是它的工作区成员，或它列出了这个项目。Python 项目自己的 requirements 文件和虚拟环境，与锁文件同样对待。锁文件里有这个包、却是别的版本，说明锁文件已经过时：结果里的版本是锁文件写的那个。某个包的版本如果是对所有包、或对这个项目统一指定的（npm、pnpm、uv 的 `overrides`，yarn 的 `resolutions`，`tool.pdm.resolution.overrides`），什么版本都算有；只替另一个包指定的（`express>qs`）不改变项目自己的要求。npm 归档包也这样核对，旁边的其他归档包就相当于它的 `node_modules`；wheel 则核对它在任何系统上都必需的包。从输入中的项目打出来的 npm 归档包，要的东西不比项目多时，不再另外点名。开发依赖和可选依赖不查。

npm 归档包算给它所在文件夹的那个项目及其工作区；放在一起的归档包互相算数。放 Python 的 wheel 或源码包的文件夹，算给它所在文件夹的那个项目；不在任何项目里时，算给与它并列的项目（`requirements.txt` 旁边的 `wheels/`）。它和名字不像环境的环境一样对待：要有该项目所要的全部才算覆盖到，也不能补上锁文件里缺的包。

只靠其他文件夹的锁文件、环境或 jar 才算覆盖到的项目，列在 `covered_from_elsewhere` 里；如果没有任何内容写明那些东西是给它的，只是恰好有它所要的全部（Java 项目是几乎全部），还会列在 `taken_for_covered` 里。环境里装着这个项目本身，就是给它的。系统自带的环境和名字像环境的（`.venv`、`my-env`、`python`），在镜像里是给所有项目的，在项目文件夹里是给那个项目的；别的名字的环境（`/srv/shop-1.1`）可能属于另一个应用。上层的 `node_modules` 是给那里 `package.json` 所写工作区的。Java 项目文件夹里的 jar，是它构建出来的、或版本与构建文件写明的一致，才算它的。Java 项目自己的 jar 或 war 放在别处、按坐标或名字认得出来的，两处都不列。某次交付里项目没带自己的锁文件或已安装的包时，[`compare`](comparing.md) 会以此为据。

Go、Composer、Bundler 或 Cargo 装进 `vendor` 文件夹的东西略过不读，依据是它们在里面或旁边留下的文件（`modules.txt`、`autoload.php`、`composer.json`）。其他叫 `vendor` 的文件夹和项目的其余部分一样读取，只是里面的 `package.json` 不会当作没带依赖包的项目来点名，拷进来的库自带的 `composer.json` 也不会当作 PHP 项目来点名。

#### 没有元数据的 Python 包

有些应用带着 Python 包，却删掉了 `.dist-info` 或 `.egg-info`。直接放在 `site-packages` 或 `dist-packages` 里、带 `__init__.py` 的文件夹，如果那里的元数据（`RECORD`、`installed-files.txt`、`top_level.txt`）都没有写明是自己的，就在 `not_covered` 的 `Python` 下点名，以 `/` 结尾。它是哪个版本无从得知，也不猜测，所以没有为它查过漏洞。名字是文件夹名，也就是导入时用的名字（PyYAML 是 `yaml`），其中也可能有应用自己的包。

以下不点名：pip 等包自己内部带的包（`pip/_vendor`）、以 `_` 开头的、放测试、示例和文档的文件夹、Linux 发行版装的、只有一个文件的包（`six.py`）、没有 `__init__.py` 的文件夹，以及放在其他名字的文件夹里的包（`pip install --target lib`）。如果某份元数据没有写明哪些文件夹是自己的，名字又和哪个文件夹都对不上（没有 `RECORD` 的 `beautifulsoup4`，文件夹是 `bs4`），那么这个 `site-packages` 里一个也不点名，因为每个都可能就是那个包。

#### 只交了源码，没有构建结果

有的交付物里有一个源码文件夹，却既没有构建文件，也没有构建出来的东西，上文那些项目文件一个也找不到。这些文件导入了什么，说明它用到了库，因此警告和摘要的 `NOT KNOWN` 一行会点名：

- `.java` 文件：包的起始文件夹及其上层都没有构建文件（单独一个 `settings.gradle` 不算），扫描到的类里没有这些文件自己的任何一个包，而且它们导入的包至少有一个也不在其中。Java 运行时自带的（`java.sql`）不算；只缺 `javax`、`jakarta` 的不点名，因为应用服务器会提供。只要有一个自己的包在场，就当作已经构建。
- `.vue`、`.jsx`、`.tsx`、`.ts` 文件和与它们放在一起的 `.js`：所在文件夹及其上层都没有 `package.json`、锁文件，`node_modules` 里也没有写明版本的包，而且按名称导入了包。源码自己有 `utils` 文件夹时，`utils/request` 不算包。

`binwitness.json` 的 `source_only` 里两种都有，分别在 `Java` 和 `npm` 下：`folders` 是各个文件夹和其中的文件数，`imports` 是导入的内容、各有多少个文件导入，以及第一处的位置（`first`，写作 `路径:行号`）。Java 记的是包（`com.alibaba.fastjson`），npm 记的是 `package.json` 里那样的名称。导入语句不写版本，Java 的连是哪个库都不写，所以不会当成组件，也不会拿去查询任何服务。

只读每个文件的开头（64 KB），不编译。以下不点名：放测试、示例、文档、模板、生成代码的文件夹和 `vendor` 里的代码，jar 里的源码（`-sources.jar`），用全名或反射调用的库，脚本用 `require` 或 `import()` 加载的包。构建时改过包名的（混淆、重定位的合并 jar），类与源码对不上，已经构建过的源码也可能被点名；警告里写明了这一点。

#### 在哪里点名

摘要的 `NOT COVERED` 一行点名这些项目和 Python 包，每个生态列三个并注明还有几个，离顶层最近的排在前面；`not_covered` 里是全部。它们不影响退出状态码，否则仓库里的示例会让每次构建都失败。不需要扫描的，用 `--exclude` 排除。`not_covered_asks` 记录其中 npm、Python 和 Java 项目各自要用的包和版本范围；文件没写范围的是 `null`，来自某个地址的 npm 包也是；Java 一律是 `null`，包名用 artifactId。文件没有写全要用什么、或读不出来的，另有一项 `*`。`taken_for_covered` 里的 Java 项目如果有个别库不在 jar 之中，也记在这里；npm 和 Python 项目的锁文件读不出来时，它要用、别处又没有的包同样记在这里。

Java 项目与 jar 按 artifactId 对应，先看构建产物所在的文件夹和文件名；两者都看不出来时，项目所要的库要几乎全部在场才算，而且版本要与构建文件（或输入中的父 POM）写明的一致。版本可以写成数字或区间，也可以写在属性、Gradle 脚本自己或上层脚本的变量、`gradle.properties` 或 `constraints` 里；来自别处的版本[无从得知](limitations.md#构建文件只读不运行)，这时任何版本都算符合。jar 的坐标写明是另一个项目的，或者有坐标、名字相同而离它更近的项目时，不算这个项目的。`test` 和 `provided` 范围的依赖、可选依赖、输入中的其他模块，以及 `spring-boot-starter-*`（空壳 jar，Spring Boot 的打包插件会丢掉它们），不要求出现在 jar 之中。只有前三类依赖的模块不点名，测试数据（`src/test`、`fixtures`、`testdata`）里的也不点名。starter 带来的库，以及用版本目录里的别名引用的库（`libs.commons.text`），文件里没有写出名字：除去其他依赖用到的，剩下的 jar 够数才算有。

## 组件用哪个坐标命名

同一个文件有时以多个坐标发布：项目改过 groupId（`com.oracle.ojdbc` 与 `com.oracle.database.jdbc`）、别人重新发布的副本、某个 jar 没有变化的新版本。组件名按以下次序取第一个：

1. jar 自带 `pom.properties` 中的坐标
2. 与文件名相符的坐标
3. jar 内的包位于其 groupId 之下的坐标
4. 哈希索引里版本更多的构件（即一直在发版的那条线；仅在装了索引时）
5. 按字母序

### 索引只列出转发副本时

哈希索引每个文件只记一个坐标，记的常常是重新发布的副本（NetBeans 模块里的 commons-io、旧 `bouncycastle` groupId 下的 Bouncy Castle 1.38），原件的那个版本下就没有文件。

这时由 jar 的 `pom.properties` 指出原件，除非它写的就是索引中的那个构件、只是版本不同（`7.4.1` 对 `7.4.1.jre8`，或快照版本）。

没有的话，由文件名（`bcprov-jdk14-1.38.jar`）指出，条件是索引认识这个构件、其下没有该版本的文件，且该版本的编号方式与这个构件的已发布版本相同；发布这个构件的 groupId 有多个时，依次取 jar 内的包位于其下的、该版本前后都有发布版本的、索引所记的、发布版本更多的。

索引所记的坐标同样与文件名相符时（`one.gfw:activation` 下的 `activation-1.1.1.jar`），只有它是包名之外的一次性转发才让位：索引所记的 groupId 下这个构件没有别的版本、jar 内的包也不在它之下，而包所在的 groupId（`javax.activation`）发布过更早的版本、其下又没有这个版本的文件。

项目可能把同一个 jar 原样以新版本再发布一次，索引只记其中一个版本。这时由文件名给出版本（`google-extensions-0.7.1.jar`，索引记在 0.6 下），条件是索引里这个 groupId 下有别的构件是该版本。没有的话，文件名被改成该项目从没有过的版本时，仍按文件内容对应的版本算。

改了 groupId 的项目会在新 groupId 下继续发版，所以不让位；包所在的 groupId 起步更晚的也不让位（`dom4j:dom4j` 1.6.1，而不是 `org.dom4j`）。

名称不变的文件，也可能还以另一个 groupId 发布过，而索引没有体现：`hsqldb:hsqldb` 1.8.0.10 同时也是 `org.hsqldb:hsqldb`，漏洞公告登记在后者名下。公告所登记的 groupId 是 jar 内的包所在的 groupId，或与索引所记的 groupId 末段同名时，只要公告列出了这个版本、而索引在该 groupId 下没有这个版本的文件，就计入该组件，并注明公告针对的坐标（`via`）。

### 同一版本的几个副本

内容同时对上同一版本几个副本的 jar，取打包差异最少的那个命名：是原件，而不是 `org.lucee` 重新发布的 `commons-collections`。其余坐标随文件列出（`also_published_as`），登记在其中任何一个坐标下的漏洞公告都计入该组件，并注明公告针对的是哪个坐标。同一构件的其他版本，只有在 `pom.properties` 和文件名都没写明版本时才计入。
