# binwitness

[English](https://github.com/Wushangyin/binwitness/blob/main/README.md) · **简体中文**

面向**实际交付物**的软件成分分析：jar、war、`docker save` 镜像、zip 包、前端构建产物和 Python 环境，不论嵌套多少层都会逐层拆开。结果中的每个组件都附带识别它的证据，报告的每一行都经得起追问。对每个有漏洞的组件，它会指出离开该包全部公告的最近已发布版本。

```
$ binwitness scan release.zip -o out
components   34  (maven 34; exact 5, declared 29)
jars         5 distinct: third-party 5
vulns        133 distinct: critical 12, high 73, medium 46, low 2, known exploited 2
  critical CVE-2021-44228       org.apache.logging.log4j:log4j-core 2.14.1, upgrade to 2.25.4 KEV
  critical CVE-2015-7501        commons-collections:commons-collections 3.2.1, upgrade to 3.2.2
  critical CVE-2019-16942       com.fasterxml.jackson.core:jackson-databind 2.9.10, upgrade to 2.18.11
  ...
upgrades     upgrade on the same line 22; 2 advisories name a fixed version that is not published
candidates   2 NVD records not attributed to a package in the local OSV data, not counted above
licenses     permissive 34
```

以上有删减，[完整摘要](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/output.md#终端摘要)见文档。这个 zip 里是从 Maven Central 下载的五个 jar，扫描从中识别出 34 个组件：netty-all 内含 27 个模块，mybatis 里 shade 了 ognl 和 javassist。`netty-all` 本身名下的公告都不影响这个版本，它的模块名下却有 71 条。jackson-databind 给的是 2.18.11，而不是修复其第一条发现的 2.9.10.1，因为此后几十条公告同样覆盖 2.9.10.1。（数字基于 2026 年 10 月的数据。）

## 为什么还要一个 SCA 工具

Trivy、Syft/Grype 和 OSV-Scanner 在识别 jar、报告漏洞方面都做得很好。binwitness 面向的是另一种角色：接收别人的交付物、并要为检查结果签字负责的审查者。

- 组件只凭证据命名：内容与已发布构件对得上，或者它自己声明了坐标。合并进 jar 或打包产物的库，自己的代码里还写着版本的，也会列出，并标明依据较弱。从不由文件名推断坐标；认不出的列为未识别，并写明原因。
- fat jar 构建会把依赖重新压缩，文件哈希因此对不上。binwitness 拿这样的 jar 与其发布件逐条比对，分清是只重新打了包，还是类被改过。
- 升级目标是确实发布过、并且用该包全部公告核对过的版本。公告里的「修复版本」只是某一个缺陷的首个修复。
- 可以逐条核对另一个扫描工具的报告，并为每一处分歧归类。
- 没查到的从不当作没问题：查询失败时结果标为 `INCOMPLETE`，没有公告归到具体包名下的 CVE 作为候选单独列出，每个数据源都注明日期。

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

binwitness 只用 Python 标准库（3.10+）。可选的 MCP 服务需要 MCP SDK。

## 扫描

```
binwitness scan INPUT... -o OUTDIR [options]
```

| 交付物中的内容 | 读取什么 |
|---|---|
| Java | 任意层级的 jar（fat jar、war、ear、插件），以及 shade 在其中的库 |
| JavaScript | `package-lock.json`、`yarn.lock`、`pnpm-lock.yaml`、`node_modules`、npm 打包的归档（`.tgz`），以及与 npm 发布版相同的拷入 `.js` 文件 |
| Python | `requirements*.txt`、`poetry.lock`、`uv.lock`、`pdm.lock`、`Pipfile.lock`、`pylock.toml`、已安装的包、wheel 和源码包 |
| 容器镜像 | `docker save` 的 tar 包和 OCI 镜像布局，只看最终镜像中存在的文件 |
| 压缩包 | zip、tar、rar 和 7z |

源码仓库要在构建之后扫描：版本在 jar 和锁文件里，不在 `pom.xml` 或 `package.json` 里。没有构建的后端、没有锁文件的前端，会在摘要的 `NOT COVERED` 一行点名；Go、.NET 等不在范围内的生态，它们的依赖文件也在这一行。操作系统软件包和原生库同样不在范围内。

常用选项：

| 选项 | 作用 |
|---|---|
| `--first-party-group com.acme` | 自有代码的 Maven groupId：不做查询，单独列出。自有的包用 `--first-party-npm @acme/` 和 `--first-party-pypi acme-` |
| `--fail-on high` | 发现该等级及以上的问题时以状态码 3 退出；没有发现、但扫描不完整或什么都没找到时以状态码 4 退出（用于 CI）；[状态码 0 的含义](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/scanning.md#--fail-on-的退出状态码) |
| `--fail-on-kev` | 对已知被利用的发现同样处理，不看等级 |
| `--fail-on-ignore-dev` | 配合以上任一选项：只影响开发依赖的发现不计入，恶意包除外 |
| `--accepted 文件` | 配合以上任一选项：文件里[已接受的风险](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/gate.md#已接受的风险)不计入 |
| `--lookup auto\|local\|online` | 由[本地数据集](#本地数据集)还是在线服务回答查询 |
| `--offline` | 不联网，只用本地数据集和响应缓存 |
| `--class-search` | 尝试识别不带坐标的重新构建 jar；每个这样的 jar 会向 Maven Central 发送一个类名 |
| `--maven-repo URL` | 另一个 Maven 仓库，用于 Maven Central 没有的版本 |

全部选项，以及每类文件怎样识别，见[扫描](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/scanning.md)。

### 输出

| 文件 | 内容 |
|---|---|
| `binwitness.json` | 全部信息：组件及其证据和位置、发现、升级建议、未识别文件、警告、各数据源及日期 |
| `sbom.cdx.json`、`sbom.spdx.json` | CycloneDX 1.5 和 SPDX 2.3 的 SBOM |
| `components.csv`、`vulnerabilities.csv` | 组件和漏洞的表格形式 |
| `upgrades.csv` | 按先后顺序列出[要升级什么](#升级建议)、每一步能消除什么、还剩什么 |
| `candidates.csv` | [NVD 候选](#nvd-候选) |
| `project-files.json` | 扫描目录时才有：目录中文件的加盐摘要，用来核对[审阅的证据](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/mcp.md#跟扫描时一样的文件) |

查询失败时，摘要中会有一行 `INCOMPLETE`，没查到漏洞数据的组件也会标明：它的零是「没查」，不是「没有」。各文件的内容，以及严重等级、重复公告和许可证怎样处理，见[输出](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/output.md)。

### 依赖关系图

jar 之间按各自 POM 声明的依赖相连，两份 SBOM 都带这张图。对有发现的 npm 包和 Python 包，结果还写明它[由谁带入](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/output.md#包由谁带入)：哪些包要求它、要求的范围是什么、建议的版本是否在范围之内。见[依赖关系图](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/output.md#依赖关系图)。

### NVD 候选

有些 CVE 始终没有指名到包的公告，NVD 只按产品（CPE）描述它们。binwitness 从 OSV 已归属到某个包的那些 CVE 学出哪个 CPE 代表这个包，从不拿名称去比，再列出该 CPE 覆盖在用版本的其他记录。装了 `cvelist` 数据集时，NVD 还没配 CPE 的记录也按 CNA 自己发布的内容来读。公告针对的是同一项目的另一个模块时，有依据表明交付的这个库也有该缺陷的，列为候选；无从判断的，单独列出。

候选是供人工复核的线索，不计入发现及其计数，也不参与 `--fail-on`。它需要本地数据（`binwitness db sync nvd vulns`），没装时摘要会写明候选未检查。见 [NVD 候选](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/candidates.md)。

被扫描的应用本身也可能是个产品，有自己的 CVE。没有按产品查过时，摘要会写明；用 `--product 厂商:产品:版本` 列出 NVD 中它的记录，与发现分开，名字用 `binwitness products 关键字` 查。

### 升级建议

对每个有漏洞的组件，binwitness 读取该包的全部公告和实际发布过的版本列表，给出离开这些公告的最近版本，同一主版本线上有的优先。只有换主版本线才有用、没有任何已发布版本有用，或构件已迁到新坐标时，都会写明。Spring 各模块这类一起发布的构件只给一个共同的目标。`upgrades.csv` 按先后顺序列出每一步，摘要显示前 20 步。不评估与应用的兼容性。见[升级建议](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/upgrades.md)。

### 可达性

对 Java，每条发现都注明应用自己的类能否到达修复改动的类或公告点名的类。答案有三种：`potential_path`，附上类链和每一步的证据；`no_path_found`；`not_analysed`，写明原因。搜索的是类，不是方法。

它是给审查者的证据，不是过滤器：不因此删除或降级任何发现。有路径不证明缺陷能被利用，「未发现路径」也不证明不能。怎样搜索、哪些情形不跟踪，见[可达性](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/reachability.md)。

## 本地数据集

默认情况下，binwitness 向在线服务查询并缓存每个回答。也可以把整个数据集保存在本地，增量更新：

```
binwitness db sync java               # Maven 包的 OSV 公告、KEV、Maven Central 哈希索引
binwitness db sync all                # 全部，包括候选所需的
binwitness db sync                    # 更新已安装的数据集
binwitness db status
```

装好之后，用 `--lookup local` 识别 jar、匹配漏洞时不向外发送任何内容。哈希索引要下载 1 GB，其余的较小。各数据集的内容、大小和来源，以及哪些查询仍需联网，见[本地数据集](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/datasets.md)。在不联网的机器上，`binwitness cache` 可以列出扫描缺的许可证和依赖，[拿到另一台机器上查](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/network.md#不联网的机器)。

## 对比两次扫描

```
binwitness compare first/ second/ -o comparison
```

用于复测。每条发现给出一个状态和原因：`fixed`（已修复）、`remaining`（仍存在）、`new`（新出现）、`unconfirmed`（没有出现，但新扫描说明不了原因）或 `no-longer-reported`（变的是公告，不是交付物）。不查询任何服务。见[对比两次扫描](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/comparing.md#对比两次扫描)。

`compare` 也可以用 `--fail-on` 这组选项，这时只计入新增的和变严重的。哪些计入、怎样把一条风险接受到某一天为止，以及 GitHub Actions 的写法，见 [CI 门禁](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/gate.md)。

## 可以转交的报告

```
binwitness report out --language zh-CN
```

用扫描结果生成中文的 `out/report.html`（不加 `--language` 时是英文的）：单独一页，可以在浏览器里看或打印，没有脚本，也不加载任何内容。先写没查到的，再写要改什么，最后是每条漏洞及其依据。见 [`report.html`](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/output.md#reporthtml)。

## 核对其他扫描工具的结果

```
binwitness crosscheck out/binwitness.json other-tool.csv -o crosscheck.json
```

读入另一个工具导出的 CycloneDX 或 CSV。其中 binwitness 没有复现的每条发现，都到 GitHub 已审核的公告里查证并归类：确属漏报、属于同一项目的另一个模块、属于另一个包、版本不在受影响范围内，或公告没有指明任何包。见[核对其他扫描工具的结果](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/comparing.md#核对其他扫描工具的结果)。

## MCP 服务

`binwitness mcp` 通过 [Model Context Protocol](https://modelcontextprotocol.io)（stdio）让 AI 助手发起扫描、阅读结果：

```
claude mcp add binwitness -- binwitness mcp --root /home/me/deliveries --lookup local
```

助手只能扫描 `--root` 之下的文件。默认不返回任何代码：能否读反汇编的类和配置文件由 `--code-access` 决定，其中 `masked` 级别会把应用的名称和字符串换成代号。规则定不下来的问题，例如 npm 或 Python 项目有没有用到包里有缺陷的部分，助手可以给出判断，连同 binwitness 核对过的证据一起记录；发现及其数量不变。其他客户端的配置、全部工具和各访问级别，见 [MCP 服务](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/mcp.md)。

## 哪些信息会离开你的机器

不上传任何文件内容。联网扫描会发送 jar 的 SHA-1、可能是拷入库的 JavaScript 文件的 SHA-256、这些文件所属或自称的公开包名、组件坐标和版本、CVE 编号；计算可达性时，会获取公告所引用的修复提交。自有 jar 不做查询；来自你自己的包仓库的包名，以及 Maven 坐标，只有确知是公开的才发送。只有开启 `--class-search` 才会发送类名。使用 `--lookup local` 时不发送任何内容。每次扫描都把发送了什么、为哪一项发送写进 `requests.jsonl`。

MCP 服务返回的内容会交给所连接的客户端，进而可能进入模型服务。完整清单和访问的每个服务，见[哪些信息会离开你的机器](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/network.md)。

## 局限

- 漏洞覆盖范围就是 OSV 的覆盖范围。不查询厂商私有漏洞库和各国的国家漏洞库，漏洞数应视为下限。
- 私有构建、分叉版本，以及不带 `pom.properties` 的改包名副本会保持未识别，除非同一交付物里还有一份已识别的副本，或者 `--class-search` 找到了它。
- webpack 或 rollup 合并进打包产物的代码，只列得出在代码里写着版本的库，请把锁文件一起交付。
- Python 包以锁文件、requirements 文件和安装元数据为准，不把已安装的文件与发布的比对，也没有候选和可达性。
- 冷缓存扫描大部分时间在等待查询：含 190 个 jar 的 war 约需三分钟，上千个 jar 的交付物约需一刻钟。

其余见[局限](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/limitations.md)，依赖结果之前请先读一遍。

## 文档

| 篇目 | 内容 |
|---|---|
| [扫描](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/scanning.md) | 选项、每类文件怎样识别、组件用哪个坐标命名 |
| [输出](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/output.md) | 终端摘要、各文件、严重等级、许可证、依赖关系图 |
| [NVD 候选](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/candidates.md) | CPE 怎样与包关联、哪些不列入或标记、CNA 的记录 |
| [升级建议](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/upgrades.md) | 各种结论、目标版本的选法、注意事项 |
| [可达性](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/reachability.md) | 三种答案、怎样搜索、不跟踪的情形 |
| [本地数据集](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/datasets.md) | 内容和大小、查询方式、更新机制、来源与条款 |
| [对比与核对](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/comparing.md) | 同一交付物的两次扫描、复测的步骤、另一个扫描工具的报告 |
| [CI 门禁](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/gate.md) | 退出状态码、哪些计入、已接受的风险、例子 |
| [MCP 服务](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/mcp.md) | 客户端配置、工具、代码访问、审阅记录、披露日志 |
| [哪些信息会离开你的机器](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/network.md) | 发送什么、发给哪个服务 |
| [局限](https://github.com/Wushangyin/binwitness/blob/main/docs/zh-CN/limitations.md) | 结果说明不了什么 |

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
