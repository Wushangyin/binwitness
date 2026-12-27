# 哪些信息会离开你的机器

[README](../../README.zh-CN.md) · [English](../network.md) · **简体中文**

binwitness 会向公共服务发送以下内容：

- jar 的 SHA-1 哈希；可能是拷入的库的 JavaScript 文件的 SHA-256 哈希（项目自己的普通源码和构建配置不查询）
- 这类文件还会发送包名：哈希索引答出来的那个包；从文件开头的注释、文件名、所在目录或注释里的仓库地址读出的库名，但只限 binwitness 自带的公开包名单里有的（cdnjs 和 WebJars 上的库、有公告的包、jsDelivr 上请求最多的包），或者哈希索引在这次扫描里答出来过的。其他名字一律不发送，所以你自己的脚本和目录叫什么不会离开本机；npm 上没有的版本号也不发送
- 组件坐标和版本，包括以归档形式放在交付物里的包（npm 的 `.tgz`、wheel 和 Python 源码包），以及 jar、war 自己写明的坐标。自家的用 `--first-party-npm` 和 `--first-party-group` 排除
- CVE 编号
- 计算升级建议时，有漏洞的包的名称：发给 OSV 以取其全部公告，发给 Maven Central、`--maven-repo` 仓库、npm registry 或 PyPI 以取其已发布版本
- 同样为计算升级建议，有 Python 包存在发现时：同一锁文件、清单或环境里其他包的名称和版本，发给 PyPI 以取各自要求了什么（文件里已写明的不查）
- 可能没写全的 [requirements 文件](scanning.md#requirements-文件)里各个包的名称和版本，发给 PyPI 以取各自要求了什么。`--no-vulns` 可关闭
- 计算[可达性](reachability.md)时，发现的公告所引用的 GitHub 提交和拉取请求，用来读出每个修复改动了哪些类，本地 `fixes` 数据集里有本版本读法的除外。这些是取自公告的公开地址，不发送交付物的任何代码。`--no-reachability` 可关闭
- 仅在开启 `--class-search` 时：为其他方式都认不出的每个 jar 发送一个完整类名，并查询其文件名和 manifest 提示的坐标。`--first-party-group` 前缀下的类从不发送。未识别的 jar 可能是私有代码，其类名可能暴露包名，介意的话不要开启这个选项。

不会上传任何文件内容。自有 jar 不做查询。

使用 `--maven-mirror` 时，对中央仓文件的请求改发给镜像，镜像的运营方能看到你查了哪些坐标。`--maven-repo` 仓库的运营方同样能看到向它查询的坐标。

使用 `--lookup local` 时不发送任何内容。`binwitness db sync` 只下载公开数据集，不发送任何与你的文件有关的信息。

## MCP 服务

MCP 服务对外发往公共服务的，只是它所运行的扫描和工具发送的内容；代码、资源与本地事实工具全部只在本地读取 `<scan dir>/code/`，不发任何网络请求。审阅在本地对照扫描结果和项目文件核对；只有证据引用的公告原文本地数据集里没有时，才向 OSV 发送公告编号，`--lookup local` 时从不发送。

但 MCP 服务返回**给所连接 MCP 客户端**（进而可能进入该客户端调用的模型服务）的内容取决于 `--code-access` 选项（默认 `none`，不返回任何字节码或配置），每次代码、资源或事实的返回都会记在本地 `<scan dir>/disclosures.jsonl` 里。

## 不联网的机器

要在不联网的机器上扫描，从联网的机器上拷贝数据集目录，需要的话再拷贝响应缓存（`--cache-dir`，默认 `~/.cache/binwitness`），扫描时加 `--offline`。不加的话，每次查询都会重试好几遍，合起来可能要很多分钟：第一次连接失败时，错误输出里会立刻写明是哪个主机连不上，扫描则继续重试。

数据集里没有许可证，也没有已发布的 POM。离线扫描缺的这两样，可以拿到另一台机器上查，再带回来：

```
binwitness cache wanted result -o wanted.txt                       # 在扫描的机器上；result 是扫描的输出目录
binwitness cache fetch wanted.txt -o answers                       # 在联网的机器上；不需要数据集
binwitness scan INPUT... -o result --offline --cache-dir answers   # 把目录带回扫描的机器，重扫一遍
```

`wanted.txt` 是文本文件，每行一个 Maven 构件：先写 `groupId:artifactId:version`，后面写缺什么。`license` 是许可证；`pom` 是已发布的 POM，不带 `pom.xml` 的 jar 依赖什么要从它得知。清单只列 `maven-hashes` 数据集（Maven Central 公开索引的本地副本）里有的构件，没装这个数据集就不生成清单。数据集里没有的只在屏幕上列出，不写进清单：其中有私有构件，也有少数数据集没收录的公开构件，后者可以自己加一行。自有组件不会提到，文件名、路径、哈希和漏洞发现也不会写进去。清单带出去之前可以自行删行。

`cache fetch` 就这些构件查询 deps.dev 和 Maven Central，并向 Maven Central 取它们的 POM 写明的父 POM。只缺 POM 的构件不会发给 deps.dev。清单里有别的内容时拒绝执行，什么也不发。每个答案都会从目录里读回一遍。有查询失败时会写明，并以状态码 1 退出；再运行一次，只查还缺的。

那次扫描用 `--cache-dir` 指定的目录代替默认缓存。两边都要用时，把目录里的内容拷进默认缓存。用了 `--maven-mirror` 的，两条命令和扫描都要给同一个地址。npm 包、Python 包，以及用 `--maven-repo` 指定的仓库，不在此列。

## 访问的服务

| 服务 | 用途 |
|---|---|
| [deps.dev](https://deps.dev) | jar 哈希查坐标；许可证 |
| [Maven Central](https://central.sonatype.com) | 哈希搜索兜底；发布的校验和；POM 中的许可证和依赖；`--class-search`；升级建议的版本列表；`crosscheck` 查 groupId 下的模块；候选用的判断迁移和打包方式的 POM、其他模块 jar 的文件目录 |
| 用 `--maven-repo` 指定的仓库 | 中央仓没有的版本的校验和、jar 目录、POM 中的许可证和依赖、版本列表 |
| [OSV.dev](https://osv.dev) | 漏洞（GitHub 安全公告及其他来源）；升级建议所需的有漏洞的包的全部公告 |
| [npm registry](https://www.npmjs.com) | 升级建议所需的有漏洞的 npm 包的已发布版本；JavaScript 文件匹配到的、或按注释、文件名、路径判断所属的包的已发布版本 |
| [PyPI](https://pypi.org) | 升级建议所需的有漏洞的 Python 包的已发布版本，以及同一项目里其他包、requirements 文件里各个包的要求 |
| files.pythonhosted.org | PyPI 的文件服务器：PyPI 的回答没写该版本要求什么时，读取其 wheel 的元数据 |
| [jsDelivr](https://www.jsdelivr.com) | JavaScript 文件哈希；匹配版本前后相邻版本的文件列表，以及按注释、文件名、路径判断所属版本的文件列表 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 已知被利用标记 |
| [OSV 数据存储桶](https://google.github.io/osv.dev/data/) | OSV 数据集的 `db sync` |
| [ghcr.io](https://github.com/aquasecurity/trivy-java-db) | Maven Central 哈希索引的 `db sync` |
| [Maven Central 索引](https://repo1.maven.org/maven2/.index/) | `db sync`：哈希索引的每周新增 |
| [NVD 数据源](https://nvd.nist.gov/vuln/data-feeds) | `nvd` 数据集的 `db sync` |
| [Spring 安全公告](https://spring.io/security) | `spring` 数据集的 `db sync` |
| [cvelistV5](https://github.com/CVEProject/cvelistV5) | `cvelist` 数据集的 `db sync`：从 github.com 取快照和改动，从 raw.githubusercontent.com 逐条取记录 |
| [GitHub 提交](https://github.com) | `fixes` 数据集的 `db sync`：候选的记录、OSV 公告或 Tomcat 安全页所引用的每个提交的 diff；扫描时为可达性取发现的公告所引用的每个提交或拉取请求的 diff |
| [Apache Tomcat 安全页](https://tomcat.apache.org/security.html) | `fixes` 数据集的 `db sync`：每个 CVE 列出的提交 |
| [GitHub 安全公告](https://github.com/advisories) | 仅 `crosscheck` |
