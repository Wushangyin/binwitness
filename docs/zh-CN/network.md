# 哪些信息会离开你的机器

[README](../../README.zh-CN.md) · [English](../network.md) · **简体中文**

binwitness 会向公共服务发送以下内容：

- jar 的 SHA-1 哈希；可能是拷入的库的 JavaScript 文件的 SHA-256 哈希（项目自己的普通源码和构建配置不查询）
- 这类文件还会发送包名：哈希索引答出来的那个包；从文件开头的注释、文件名、所在目录或注释里的仓库地址读出的库名，但只限 binwitness 自带的公开包名单里有的（cdnjs 和 WebJars 上的库、有公告的包、jsDelivr 上请求最多的包），或者哈希索引在这次扫描里答出来过的。其他名字一律不发送，所以你自己的脚本和目录叫什么不会离开本机；npm 上没有的版本号也不发送
- 组件坐标和版本，包括以归档形式放在交付物里的包（npm 的 `.tgz`、wheel 和 Python 源码包），以及 jar、war 自己写明的坐标。自家的用 `--first-party-npm`、`--first-party-pypi` 和 `--first-party-group` 排除；[来自你自己的包仓库](#来自自有包仓库的包)或项目旁边的文件、又不确定是否公开的包也不发送
- CVE 编号
- 计算升级建议时，有漏洞的包的名称：发给 OSV 以取其全部公告，发给 Maven Central、`--maven-repo` 仓库、npm registry 或 PyPI 以取其已发布版本
- 同样为计算升级建议，有 Python 包存在发现时：同一锁文件、清单或环境里其他包的名称和版本，发给 PyPI 以取各自要求了什么（文件里已写明的不查）
- 可能没写全的 [requirements 文件](scanning.md#requirements-文件)里各个包的名称和版本，发给 PyPI 以取各自要求了什么。`--no-vulns` 可关闭
- 计算[可达性](reachability.md)时，发现的公告所引用的 GitHub 提交和拉取请求，用来读出每个修复改动了哪些类，本地 `fixes` 数据集里有本版本读法的除外。这些是取自公告的公开地址，不发送交付物的任何代码。`--no-reachability` 可关闭
- 仅在开启 `--class-search` 时：为其他方式都认不出的每个 jar 发送一个完整类名，并查询其文件名和 manifest 提示的坐标。`--first-party-group` 前缀下的类从不发送。未识别的 jar 可能是私有代码，其类名可能暴露包名，介意的话不要开启这个选项。

不会上传任何文件内容。自有 jar 不做查询。

使用 `--maven-mirror` 时，对中央仓文件的请求改发给镜像，镜像的运营方能看到你查了哪些坐标。`--maven-repo` 仓库的运营方同样能看到向它查询的坐标。只从这类仓库得知的父 POM 只在那里查，不问 Maven Central，除非交付物里已有出自 Maven Central 的 jar，且其 [groupId 与它相关](output.md#依赖关系图)。

使用 `--lookup local` 时不发送任何内容。`binwitness db sync` 只下载公开数据集，不发送任何与你的文件有关的信息。

## 来自自有包仓库的包

锁文件和 requirements 文件可以写明包来自哪个主机。主机是[公共包仓库或它的镜像](#视为公共的主机)时，所有包名照常查询。是其他主机时，只有 binwitness 自带的公开包名单里有的名称才会发送：名单收录有公告的包和用得最多的包，npm 3.7 万个，PyPI 1.6 万个。主机名从不发送。

来自其他主机、又不在名单里的包，按下表处理：

| 情况 | 处理 |
|---|---|
| 这个主机上没有一个包在名单里 | 把它当成你自己的包仓库，它的包当成自有的，与用选项指明的一样：不列为组件，摘要里用一行写明主机和个数，扫描算查全 |
| 这个主机也提供名单里的包，或者包也可能来自公共包仓库（只写了 `--extra-index-url`、没有另写 `--index-url`） | 列为组件，标明没有查询。扫描结果为 `INCOMPLETE`；没有别的要计入时，[`--fail-on`](gate.md#退出状态码) 以 4 退出 |
| 主机是谁都能放文件、公开私有都有的：`github.com`、`gitlab.com`、`bitbucket.org` | 同上 |
| 文件没有写主机，写的是项目旁边的归档或代码仓库（`file:lib-1.2.0.tgz`、`./wheels/lib-1.2.0-py3-none-any.whl`、`git+file:///srv/lib`） | 同上 |
| 本地[装了](datasets.md)这个生态的公告库 | 在本地查，不发送 |

扫描因此标为 `INCOMPLETE` 时，写明这些包是什么即可：

- `--first-party-npm @acme/` 或 `--first-party-pypi acme-`：它们是自有的。
- `--public-mirror npm.acme.example`：这个主机上只有公开的包，写了就全部查询。
- `--public-npm 包名` 或 `--public-pypi 包名`：这个包是公开的，不论从哪里取得。`--public-npm @acme/` 指整个 scope。

已安装的包自己不说明来源，所以一个文件对某个名称的说明，对交付物里这个包的所有副本都算数：

- 有一个文件写明它来自公共包仓库，就按公开的包处理，各个版本都查询。
- 锁文件或 requirements 文件写明它来自代码仓库（`git+ssh://...`），按那个主机照上表处理；没写版本的，按所在文件写的索引地址处理。
- 来自项目里的文件夹、又不在名单里的，当成自有的。另一个文件又向包仓库要它时，列为组件，标明没有查询。

文件里没写主机的包，以及只有安装目录、没有别的文件提到的包，按来自公共包仓库处理，照常查询。以下几种情形里多半是公开的包，也照此处理；其中有自有的包时，请用 `--first-party-npm` 或 `--first-party-pypi` 指明：

- 已安装的包，其 `direct_url.json` 指向一个文件，例如构建镜像时先把 wheel 拷进去再安装。
- requirements 文件写了 `--no-index`，或 `--find-links` 加一个文件夹；`uv.lock` 的 registry 是一个文件夹。
- 使用离线镜像的旧版 `yarn.lock`，里面只有文件名。
- requirements 文件的索引地址写在它引入的另一个文件里，而那个文件[没有读到](scanning.md#requirements-文件)。这时扫描结果为 `INCOMPLETE`，并点出那个文件。
- 只在设置里写明的包仓库，如 `.npmrc`、`pip.conf` 或 `pyproject.toml` 里的配置。判断来源时不读这些设置。

查了却哪个包仓库都没有的名称，在摘要末尾列出，并给出下次可用的选项，写上就不会再发送。已发布的文件（如某个库的 POM）里提到的名称不列，因为那不是你们自己的。全部名称在 `binwitness.json` 的 `names_not_published` 里，没有发送的包在 `kept_back` 里。

### 视为公共的主机

- npm：`registry.npmjs.org`、`registry.npmjs.com`、`registry.yarnpkg.com`、`npm.jsr.io`、`registry.npmmirror.com`、`cdn.npmmirror.com`、`registry.npm.taobao.org`、`registry.nlark.com`、`r.cnpmjs.org`、`registry.cnpmjs.org`、`npmreg.proxy.ustclug.org`
- Python：`pypi.org`、`files.pythonhosted.org`、`pypi.python.org`、`test.pypi.org`、`test-files.pythonhosted.org`、`download.pytorch.org`、`www.piwheels.org`、`pypi.nvidia.com`、`pypi.ngc.nvidia.com`、`pypi.anaconda.org`、`pypi.tuna.tsinghua.edu.cn`、`pypi.douban.com`、`pypi.doubanio.com`、`pypi.mirrors.ustc.edu.cn`
- 两者的镜像：`mirrors.tuna.tsinghua.edu.cn`、`mirrors.aliyun.com`、`mirrors.cloud.tencent.com`、`mirrors.tencentyun.com`、`mirrors.huaweicloud.com`、`repo.huaweicloud.com`、`mirror.baidu.com`、`mirrors.163.com`、`mirrors.volces.com`、`mirrors.ustc.edu.cn`、`mirrors.bfsu.edu.cn`、`mirror.sjtu.edu.cn`、`mirrors.zju.edu.cn`、`mirror.nju.edu.cn`、`mirrors.pku.edu.cn`、`mirrors.sustech.edu.cn`、`mirrors.hust.edu.cn`、`mirrors.jlu.edu.cn`、`mirror.lzu.edu.cn`、`mirrors.cqu.edu.cn`

## 一次扫描发送了什么（`requests.jsonl`）

每次扫描都在输出目录里写一份 `requests.jsonl`，每个请求一行 JSON。摘要的最后一行（`sent out`）给出总数，`summary.requests` 里也有。有请求没得到可用的回答时，这一行会写明有几个：服务收没收到，binwitness 不知道。

| 字段 | |
|---|---|
| `time`、`service`、`method`、`url` | 第一次询问的时间、询问的主机、请求方法和地址 |
| `body`、`range` | 随请求发送的内容，没有则不写 |
| `names` | 请求里提到的包、类和 groupId。查哈希或公告编号时为空；binwitness 判断不了时为 `null` |
| `for` | 为哪一项询问：交付物里的文件、组件或发现 |
| `answer` | `network` 是来自网络；`cache` 是以前的扫描问过，这次没有发送；`none` 是没有得到回答，或得到的不能用，比如服务或代理报错 |
| `status`、`attempts` | HTTP 状态码，以及发送了几次 |
| `redirected_to` | 服务把请求转到了哪里 |

中途停止的扫描写的是 `requests.unfinished.jsonl`，放在上一次扫描的结果旁边。

地址里的用户名和密码不写进去。这个文件会提到交付物里有什么，请跟扫描结果一样保管。其他命令发送的内容不在其中：`crosscheck` 发送另一个工具所报发现的 CVE 和 GHSA 编号；GitHub 的公告判断不了时，再发送该 Java 组件的 groupId。

## MCP 服务

MCP 服务对外发往公共服务的，只是它所运行的扫描和工具发送的内容；代码、资源与本地事实工具全部只在本地读取 `<scan dir>/code/`，不发任何网络请求。审阅在本地对照扫描结果和项目文件核对；只有证据引用的公告原文本地数据集里没有时，才向 OSV 发送公告编号，`--lookup local` 时从不发送。

但 MCP 服务返回**给所连接 MCP 客户端**（进而可能进入该客户端调用的模型服务）的内容取决于 `--code-access` 选项（默认 `none`，不返回任何字节码或配置），每次代码、资源或事实的返回都会记在本地 `<scan dir>/disclosures.jsonl` 里。

## 不联网的机器

要在不联网的机器上扫描，从联网的机器上拷贝数据集目录，需要的话再拷贝响应缓存（`--cache-dir`，默认 `~/.cache/binwitness`），扫描时加 `--offline`。不加的话，扫描会先尝试连接各个服务。第一次连接失败时，错误输出里会立刻写明是哪个主机连不上，并接着重试；约一分钟内没有任何主机回应，或扫描到结束都没有回应时，才提示可能没有网络、可以改用 `--offline`。所有服务都没有回应时，扫描约两分钟内结束，结果标为 `INCOMPLETE`（[等多久、怎么等](limitations.md#在线服务可能宕机或限流)）。

数据集里没有许可证，也没有已发布的 POM。离线扫描缺的这两样，可以拿到另一台机器上查，再带回来：

```
binwitness cache wanted result -o wanted.txt                       # 在扫描的机器上；result 是扫描的输出目录
binwitness cache fetch wanted.txt -o answers                       # 在联网的机器上；不需要数据集
binwitness scan INPUT... -o result --offline --cache-dir answers   # 把目录带回扫描的机器，重扫一遍
```

`wanted.txt` 是文本文件，每行一个 Maven 构件：先写 `groupId:artifactId:version`，后面写缺什么。`license` 是许可证；`pom` 是已发布的 POM：不带 `pom.xml` 的 jar 依赖什么要从它得知；带 `pom.xml` 的，父 POM 里另外声明的依赖要从它和它的父 POM 得知。清单只列 `maven-hashes` 数据集（Maven Central 公开索引的本地副本）里有的构件，没装这个数据集就不生成清单。数据集里没有的只在屏幕上列出，不写进清单：其中有私有构件，也有少数数据集没收录的公开构件，后者可以自己加一行。自有组件不会提到，文件名、路径、哈希和漏洞发现也不会写进去。清单带出去之前可以自行删行。

`cache fetch` 就这些构件查询 deps.dev 和 Maven Central，并向 Maven Central 取它们的 POM 写明的父 POM。只缺 POM 的构件不会发给 deps.dev。清单里有别的内容时拒绝执行，什么也不发。每个答案都会从目录里读回一遍。有查询失败时会写明，并以状态码 1 退出；再运行一次，只查还缺的。

那次扫描用 `--cache-dir` 指定的目录代替默认缓存。两边都要用时，把目录里的内容拷进默认缓存。用了 `--maven-mirror` 的，两条命令和扫描都要给同一个地址。npm 包、Python 包，以及用 `--maven-repo` 指定的仓库，不在此列。

## 访问的服务

| 服务 | 用途 |
|---|---|
| [deps.dev](https://deps.dev) | jar 哈希查坐标；许可证 |
| [Maven Central](https://central.sonatype.com) | 哈希搜索兜底；发布的校验和；POM 及其父 POM 中的许可证和依赖；`--class-search`；升级建议的版本列表；`crosscheck` 查 groupId 下的模块；候选用的判断迁移和打包方式的 POM、其他模块 jar 的文件目录 |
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
