# 扫描

[README](../../README.zh-CN.md) · [English](../scanning.md) · **简体中文**

```
binwitness scan INPUT... -o OUTDIR [options]
```

输入名和发现位置共用能区分各输入的最短尾部路径，例如 `a/app.war`、`b/app.war`。`.` 用当前目录名表示。ZIP 条目路径在各平台上都使用 `/`。

## 选项

| 选项 | 作用 |
|---|---|
| `--first-party-group com.acme` | 自有代码的 Maven groupId 前缀，按点号分隔的整段匹配，可重复。`io.net` 和 `io.net.` 都匹配 `io.net` 与 `io.net.app`，不匹配 `io.netty`。不做查询，单独列出。 |
| `--first-party-jar acme-` | 自有代码的 jar 文件名前缀，可重复。同一 jar 的任一文件名匹配即可。 |
| `--first-party-npm @acme/` | 自有 npm 包的名称前缀，可重复。 |
| `--exclude GLOB` | 跳过某些位置，例如用 `*!/<registry/unrelated:*>` 跳过多镜像 tar 包中的某一个镜像。整个目录下的文件都会被该模式跳过时（`*/target/*`），这个目录根本不进入 |
| `--class-search` | 识别不带坐标的重新构建 jar（见[下文](#不带坐标的重新构建-jar--class-search)）。每个这样的 jar 会向 Maven Central 发送一个类名，并查询其名称提示的坐标 |
| `--maven-repo URL` | 另一个发布了 Maven Central 没有的版本的 Maven 仓库：里程碑仓库、厂商或贵公司自己的仓库。在中央仓之后按给出的顺序查询校验和、jar 目录和 POM 许可证。可重复 |
| `--no-js` / `--no-licenses` / `--no-vulns` | 不查询随项目拷入的 JavaScript 文件 / 许可证 / 漏洞 |
| `--no-upgrades` | 不计算[升级建议](upgrades.md)（省掉每个有漏洞的包的公告查询和版本列表查询） |
| `--no-reachability` | 不搜索发现的[可达性](reachability.md)：每一对 Java 的都标 `not_analysed`（`turned_off`），不解析类文件，不取修复提交 |
| `--keep-code` | 在扫描结果旁写出本地代码库（`<out>/code/`），保存类文件、应用配置资源、索引和确定性脱敏映射（`names.json`），供 MCP 后续查代码（不能与 `--no-reachability` 同用） |
| `--fail-on high` | 发现该等级及以上的问题时以状态码 3 退出；没有发现、但扫描未能查全（查询失败或离线查不到）或什么都没找到时以状态码 4 退出（用于 CI） |
| `--fail-on-ignore-dev` | 配合 `--fail-on`：只影响开发依赖的发现不计入。它们仍留在所有输出里，并标明。恶意包不论在哪都计入，因为它在安装时就会运行。范围不明的依赖照常计入 |
| `--unpacker PROGRAM` | 指定 rar/7z 解压程序（`unrar`、`7z` 或 `bsdtar`），默认用 `PATH` 中找到的第一个 |
| `--lookup auto\|local\|online` | 由谁回答查询，见[本地数据集](datasets.md)。默认 `auto` |
| `--maven-mirror URL` | 从 Maven Central 的镜像获取中央仓文件（校验和、POM、jar 目录），适合离 Maven Central 较远的机器。哈希搜索和 deps.dev 仍访问各自的主机。镜像必须原样提供中央仓的文件并支持 `Range`，否则会下载整个 jar。结果会注明所用镜像（`options.mirrors`、`data_sources.online`） |
| `--offline` / `--max-age H` | 不联网，只用本地数据集和响应缓存 / 联网获取的漏洞数据超过 H 小时（默认 12）就重新获取 |
| `--workers N` | 并行查询数（默认 16）。Maven Central 搜索最多同时两个 |
| `--cache-dir DIR` / `--db-dir DIR` | 响应缓存（默认 `~/.cache/binwitness`，或 `$BINWITNESS_CACHE`）/ 本地数据集（见[本地数据集](datasets.md)） |

## 识别依据

一个组件被识别出来，依据是以下三者之一：

- `exact`：文件与某个已发布构件逐字节相同
- `content`：其中每个条目都与已发布构件逐条对上
- `declared`：构件自己声明了坐标

从不由文件名推断坐标。其余一律列为未识别，并附上它携带的线索。

### 重新打包与被修改的 jar

fat jar 构建常把依赖重新压缩：删掉目录条目、改写 manifest、时间戳也变了。文件哈希因此对不上，但代码并没有变。binwitness 读取已发布 jar 的中央目录（用 Range 请求只取文件末尾几 KB），逐条比较每个条目的 CRC-32 和大小。比较的结果有以下几种：

- `repackaged`：只有 manifest、jar 索引、签名或 `META-INF/maven` 下的 Maven 构建元数据不同
- `differs`：类或资源文件不同，并列出改动、新增和缺少的条目
- `inside-published`：打在另一个 jar 里，而外层 jar 与其发布件完全相同，那是上游自己放进去的

## 检查的内容

### Jar

适用于：任何 `.jar`，以及同样打包的插件和库（`.hpi`、`.jpi`、`.aar`、`.nar`、`.kar`、资源适配器 `.rar`），无论在顶层还是嵌在 fat jar、war、ear、zip、tar、镜像里。

按 SHA-1 查本地哈希索引（已安装时）；索引中没有的，依次查 deps.dev、Maven Central 搜索。

都查不到时，读 jar 自带的 `META-INF/maven/**/pom.properties`，先在 Maven Central、再在 `--maven-repo` 仓库中与该坐标下的发布件比对：发布的校验和一致判 `exact`，条目一致判 `content`。

只有 `.sha1` 回答中含有 40 位十六进制摘要时才比对，支持 BSD 格式。

### 哪份 `pom.properties` 是 jar 自己的

选择 `pom.properties` 时，会用同一 jar 的所有文件名比对，去掉扩展名后应为 `artifactId-version` 或 `artifactId-version-classifier`。多个声明匹配时，取 artifactId 最长的那个，artifactId 相同时优先取更长的版本号。

`--first-party-jar` 选中的 jar 只有一份声明，且文件名和自有 groupId 都对不上时，这份声明归入内嵌组件，jar 自身的坐标留空。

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

1. 取 jar 主包下的一个类到 Maven Central 搜索，并按 manifest 或文件名提示的版本缩小范围；
2. 文件名和 manifest 提示的构件名，配上该包名以及同族已识别 jar 的 groupId（`spring-core` 旁边的 `spring-jcl`）；
3. 开启 `--maven-repo` 时，再取中央仓搜索为该类列出的构件，按提示的版本查。

只接受发布件条目与该 jar 对上的候选（`content`），提示本身从不直接采信。

### shade 过的 jar

Jar 里多出的 `pom.properties` 成为包含在该 jar 中的组件（`contained_in`）。jar 唯一的 `pom.properties` 在以下情况下也这样处理：jar 的名字没有提到它，并且该构件的发布条目大半缺失（guice 只带有 cglib 的），或 jar 自有的条目比该构件还多（把整个压缩库打进去的数据库驱动）。

### 合集构件

`netty-all` 这类合集构件按 `META-INF/io.netty.versions.properties` 中的模块清单展开。漏洞公告登记在模块名下，只按 `netty-all` 自己的名字查会全部漏掉。

### npm 锁文件

适用于：`package-lock.json`（v1-v3）、`yarn.lock`（classic 和 berry）、`pnpm-lock.yaml`。

读取锁文件列出的包；锁文件记录了 dev/runtime 范围的，一并保留（npm、pnpm）。

yarn 的锁文件不记录范围，改为从旁边的 `package.json` 和各工作区的 `package.json` 推出：`dependencies` 和 `optionalDependencies` 通向的包算 runtime，只有 `devDependencies` 通向的算 dev。`peerDependencies` 不算通向，因为 yarn 不会安装它们：库的 peer 若同时列在 `devDependencies` 里，算 dev。根 `package.json` 的 `resolutions` 会照着走，只针对某个包的（`express/qs`）也一样。整个项目都读到了，才会把包判为 dev。以下情况范围仍为不明：没有根 `package.json`；分不清是哪一份的包；缺了某个工作区，或锁文件与 `package.json` 已经对不上时，除 runtime 以外的所有包。yarn 2 以后会给某些包另加要求（`packageExtensions`），锁文件里不作标记，只因此才需要的包可能被判为 dev。

pnpm 9 起不再逐包写明范围，改为从各 importer 的依赖一路推出；pnpm 为运行自身而安装的包算 dev。

别名（`name@npm:other@1.0.0`）按实际安装的包命名。

不是从包仓库装的包，见[其他来源的包](#其他来源的包)。

`node_modules` 里只认 npm 自己的 `node_modules/.package-lock.json`：各个包随发布带的锁文件从未被安装。

### 已安装的 npm 包

适用于：`node_modules/**/package.json`。

读取的是已安装的包。范围由它所属项目的锁文件说明：与那个 `node_modules` 同目录的，或者在上层、且根 `package.json` 把该目录列为工作区的。没有列出它的锁文件时，范围不明。

### requirements 文件

适用于：`requirements*.txt`、`*requirements.txt` 和 `requirements/*.txt`。

读取写死版本（`==`）的依赖，范围不明。没写死版本的，在警告里计数，并列入 `unpinned_requirements`：装的是哪个版本无从得知，所以不当作组件。写的是地址的（`name @ https://...`，或单独一个 URL、路径），按[其他来源的包](#其他来源的包)处理。

用 `-r` 或 `-c` 引入、但不在输入里或文件名不符合以上写法的文件，在警告里点名。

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

适用于：`*.dist-info/METADATA`、`site-packages` 或 `dist-packages` 里的 `*.egg-info`，以及 `.whl` 文件。

读取的是目录或镜像里已安装的 Python 包，范围由与其环境同目录或在环境内的锁文件说明（`app/.venv` 看 `app/poetry.lock`），没有则不明。

Python 自带的 `ensurepip` 里有 pip 和 setuptools 的 wheel，也会列出：只有换新版 Python 才会变。

Linux 发行版装在 `/usr/lib` 下的不报告，只在警告里计数：发行版给它们打补丁时不改版本号，而公告是按版本号判断的。

同一版本可以有几种写法（`0.14` 和 `0.14.0`），只算一个组件，写法以已安装的包为准，其次是锁文件，最后是 requirements 文件。

### 其他来源的包

适用于：上面的 npm 和 Python 文件。它们除了写包仓库里的版本，也可以写一个地址。

| 包的来源 | 在结果里 |
|---|---|
| 单独地址上或项目旁边的归档（`https://cdn.sheetjs.com/...tgz`、`file:lib-1.2.0.tgz`、wheel），或附在 GitHub release 上的文件 | 和其他组件一样列出，按写明的名称和版本查询 |
| 代码仓库（`git+https://...`、`github:owner/lib`），或 GitHub、GitLab、Bitbucket 由仓库生成的归档 | 不列为组件：分叉的名称和版本由它自己说了算，包仓库里同名包的公告对它未必成立。在警告里点名 |
| 没写明版本的归档（npm 6 及以前只写地址） | 不列为组件，在警告里点名 |
| 文件夹、工作区或链接 | 不出现：它是项目自己的一部分 |

私有包仓库和镜像也算包仓库。

警告里不出现任何地址；[`introduced_by`](output.md#包由谁带入) 里的地址去掉用户名、密码和查询串。

### 随项目拷入的 JavaScript 文件

适用于：`node_modules` 以外随项目拷入的 `.js` 文件。

脚本凭与某个 npm 发布版中的文件逐字节相同来识别（jsDelivr）。哈希索引可能返回 npm 发布版或 GitHub 标签。遇到标签时，先核对对应 npm 发布版中的文件。

同一个文件出现在多个版本里时，哈希索引也只报其中一个版本，所以只有前后相邻的版本里没有这个文件，或者交付物里的锁文件、`package.json` 声明的版本恰好含有这个文件时，才采用这个版本。否则把文件和查到含有它的版本列入 `scripts_without_version`，不生成组件，也不挂漏洞。

文件头注释写明了发布版本、但找不到相同文件的，判 `declared`。

构建配置（`*.config.js`、`.eslintrc.js`）以及 `src/`、`scripts/`、`tests/` 下的普通源码（不在资源或库目录里，没有许可证注释、UMD 包装，也未压缩）属于项目自己，不查询（`project_scripts`）。

查不到的文件中，打包工具产物（webpack、Vite、Parcel 的 chunk）列入 `bundled_scripts`，其余列入 `unmatched_scripts`。

### 扩展名看不出格式的文件

适用于：扩展名看不出格式的文件（`app.bin`、`plugin.dat`）。

看文件头：自带类文件的 zip 按 jar 检查；其他 zip、tar（含 gzip 或 xz 压缩的）、rar 和 7z 压缩包会被打开。

### 容器镜像

支持 `docker save` 的 tar 包和 OCI 镜像布局（打成 tar 或解开成目录均可），多平台镜像的每个平台分别检查。按顺序叠加各层，包括 whiteout 删除标记，所以只检查最终镜像中存在的文件。属于 JDK/JRE 安装目录（`bin/java` 或 `lib/modules` 旁边有 `release` 文件的目录）的 jar 会跳过并计数。

### 目录与压缩包

目录输入会跟随其中的符号链接；指回已遍历目录的链接不会重复进入。

大于 16 MB 的条目先写入临时文件再读取，不整个放进内存；解压后膨胀一百倍以上的条目视为解压炸弹跳过。

所有被跳过的内容（失效的链接、读不了的压缩包、解压炸弹、压缩包内的链接）都会列在警告中。

构建缓存会跳过，并列入 `skipped_build_caches`：带 `CACHEDIR.TAG` 标记的目录（Cargo 的 `target/`）、`.next/cache`、`node_modules/.cache`、`.angular/cache`、`.parcel-cache` 等。Python 虚拟环境即使带有这个标记也会读取：uv 会给它建的每个环境都加上。

### 不读取的依赖文件

binwitness 不读取的依赖文件（`go.mod`、`Cargo.toml`、`Gemfile`、`composer.json` 等，以及旁边没有锁文件或 requirements 文件的 `pyproject.toml`、`setup.py`、`Pipfile`）会在警告和 `not_covered` 中点名，免得把不含这些依赖的结果当成没有问题。

项目缺少 binwitness 用来读取版本的文件时，同样会点名：

- `pom.xml`、`build.gradle` 或 `build.gradle.kts` 所要的库不在输入的 jar 之中。请先构建项目（`mvn package`、`gradle build`），再扫描带有依赖库的 war 或 jar；如果构建出的 jar 不含依赖库，就把它们复制到旁边（`mvn dependency:copy-dependencies`）。
- `package.json` 自己和所属工作区都没有 `package-lock.json`、`yarn.lock` 或 `pnpm-lock.yaml`，也没有 `node_modules`。`npm install --package-lock-only` 可以生成锁文件，其中的版本以运行当天为准。

摘要的 `NOT COVERED` 一行点名这些项目，每个生态列三个并注明还有几个，离顶层最近的排在前面；`not_covered` 里是全部。它们不影响退出状态码，否则仓库里的示例会让每次构建都失败。不需要扫描的，用 `--exclude` 排除。

Java 项目与 jar 按 artifactId 对应，先看构建产物所在的文件夹和文件名；两者都看不出来时，项目所要的库要几乎全部在场才算。`test` 和 `provided` 范围的依赖、可选依赖、输入中的其他模块，以及 `spring-boot-starter-*`（空壳 jar，Spring Boot 的打包插件会丢掉它们），不要求出现在 jar 之中。只有前三类依赖的模块不点名，测试数据（`src/test`、`fixtures`、`testdata`）里的也不点名。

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

改了 groupId 的项目会在新 groupId 下继续发版，所以不让位；包所在的 groupId 起步更晚的也不让位（`dom4j:dom4j` 1.6.1，而不是 `org.dom4j`）。

### 同一版本的几个副本

内容同时对上同一版本几个副本的 jar，取打包差异最少的那个命名：是原件，而不是 `org.lucee` 重新发布的 `commons-collections`。其余坐标随文件列出（`also_published_as`），登记在其中任何一个坐标下的漏洞公告都计入该组件，并注明公告针对的是哪个坐标。
