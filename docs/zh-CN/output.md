# 输出

[README](../../README.zh-CN.md) · [English](../output.md) · **简体中文**

## 终端摘要

```
$ binwitness scan release.zip -o out
walked 1 input(s): 5 distinct jars, 0 npm package entries, 0 Python package entries, 0 distinct scripts
identified jars: 5 of 5
vulnerabilities: 133 distinct across 22 components
candidates: looking for NVD records not attributed to a package, for 34 component(s)
candidates: 2 NVD records not attributed to a package, for 22 components with a learned CPE
upgrade advice: looking for versions to move 22 component(s) with findings to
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

示例中的 `release.zip` 装有从 Maven Central 下载的五个 jar：log4j-core 2.14.1、jackson-databind 2.9.10、commons-collections 3.2.1、mybatis 3.4.6 和 netty-all 4.1.54.Final。扫描从中识别出 34 个组件：netty-all 内含的 27 个模块，以及 shade 进 mybatis 的 ognl 和 javassist。`netty-all` 本身名下的公告都不影响 4.1.54，它的模块名下有 71 条。

摘要先列最严重的发现（恶意包、已知被利用、严重、高危），全部发现见 `vulnerabilities.csv`。只影响开发依赖的发现标 `[dev only]`，排在同等级的其他发现之后；它照常计数，`--fail-on` 也照常算上它，除非加了 `--fail-on-ignore-dev`。只影响凭[残留的版本号](scanning.md#残留的版本号)认出的组件的发现标 `[trace]`，排在依据更强的发现之后。

每条发现都附上离开该包全部公告的最近已发布版本：jackson-databind 给的是 2.18.11，而不是修复其第一条发现的 2.9.10.1，因为此后几十条公告同样覆盖 2.9.10.1（见[升级建议](upgrades.md)）。

这五个 jar 都是库，没有可作为起点的应用代码，所以每条发现的[可达性](reachability.md)都没有分析，摘要会写明这一点。

两条候选是没有任何公告归到具体包名下的 NVD 记录；它们需要本地的 `nvd` 数据集，没装时摘要会写明候选未检查（见 [NVD 候选](candidates.md)）。

（数字基于 2026 年 10 月的数据，会随新公告的发布而增长。）

有内容没查、某个数因此可能偏小时，同一行会写明没查多少，例如 `vulns 72 distinct: critical 4, …; not checked for 53 of 535 components`。见[结果不完整时](#结果不完整时)。

文件名或组件名里可能带有换行或控制字符。在终端和 CI 日志里，这类字符写成它的编号（如 `\u000a`），名称因此不会在那里多出自己的一行。JSON 和 CSV 文件里仍是原来的名称。

## 文件

### `binwitness.json`

全部信息：组件及其证据、位置、文件哈希、与发布件的比对、同一文件的其他坐标、许可证、漏洞及每个受影响组件的[可达性](reachability.md)、升级建议；自有文件和未识别文件；警告；各数据源及获取时间。`identity` 是一个随机值，用来区分写进同一目录的前后两次扫描；`script_files` 是认出组件的那些脚本各自的 SHA-256。

`applications` 列出交付的应用本身，只列自己的坐标[不算组件](candidates.md#应用本身--product)的：`purl`、`name`、`version`、`locations`，原因写在 `why_no_component`：`first-party` 是你用选项指明的，`name-not-public` 是公开名单里没有这个包，也没有它的发现。

扫描用句子说明的内容，例如警告和原因，旁边另有一个字段写明这句话由什么组成：`warnings` 旁边是 `warnings_coded`，`reason` 旁边是 `reason_coded`，证据的 `method` 旁边是 `method_coded`，`not_checked_coded`、`targets_from_coded`、`text_coded` 同理。它是一个对象，`code` 是代码，`values` 是句中的名称和数字，其中也可以再有这样的对象；或者是由这种对象组成的列表，顺序与各句或句中各部分相同。各部分通常以 `, `（名称之间）或 `; `（句子之间）相连；不是这样相连的，写成含 `parts`（各部分）和 `between`（中间的文字）的对象。[中文报告](#reporthtml)就是用它们生成的。句子的措辞在任何版本中都可能调整，意思以代码为准；以后的版本可能增加代码。1.20.0 之前的版本写的结果里没有这些字段。

### `sbom.cdx.json`

CycloneDX 1.5 SBOM，含漏洞、识别证据、出现位置和[依赖关系图](#依赖关系图)。

同一组件出现在几个不同文件里的，每个文件一条，各带哈希；如果还合并进了其他 jar，另有一条不带哈希的（`bom-ref` 以 `#merged` 结尾）。自有 jar 和未识别 jar 作为 `file` 组件列出，带哈希。

可识别的 SPDX 表达式写入 `expression`，其他声明的原文保存在 `license.name` 中。按名称识别出的许可证有 SPDX 编号时，写入 `license.id`。`metadata.component` 描述被扫描的对象。

漏洞的可达性写成 `binwitness:reachability` 属性，而不是 VEX 的 `analysis`：「未发现路径」不等于「不受影响」。

扫描没查到的内容写成 `metadata` 的 `binwitness:incomplete` 属性：摘要中 `INCOMPLETE`、`NOT COVERED`、`MISSING` 和 `NO VERSION` 的每一项各一条，未识别的 jar 一条，内容不清楚的[打包脚本](scanning.md#随项目拷入的-javascript-文件)一条，[只交了源码、没有构建结果的](scanning.md#只交了源码没有构建结果)每种语言一条，使用 `--no-vulns` 时另有一条。全部查完的扫描没有这个属性。

### `sbom.spdx.json`

SPDX 2.3 SBOM，包与 CycloneDX 相同：每个输入、每个文件各一个，合并进其他 jar 的组件也有一个；都带 purl 和声明的许可证，文件另带校验和。

`CONTAINS` 按各自的发现位置给出（war 里的 jar、shade 进某个 jar 的库），`DEPENDS_ON` 即依赖关系图。漏洞写成受影响包上指向 OSV 的 `SECURITY` 引用。

保留声明中明确写出的 GPL、LGPL 和 AGPL 的 `-only`、`-or-later` 编号及可识别的 `WITH` 例外。无法识别的声明用 `LicenseRef-` 保留原文。

扫描没查到的内容写在文档的 `comment` 里，以 `Not complete:` 开头。没有查询漏洞的包，它自己的 `comment` 也会写明，并写出原因。

### `components.csv` 和 `vulnerabilities.csv`

组件和漏洞的表格形式，UTF-8 带字节顺序标记，Excel 打开非 ASCII 路径不会乱码。

`components.csv` 的最后五列是升级建议、发布族、[包由谁带入](#包由谁带入)、`vulnerabilities as a product` 和 `why no license`；发布族成员的升级建议写族的目标，自己单独升级的目标放在括号里。`vulnerabilities as a product` 只在交付的应用[没有按产品查过漏洞](candidates.md#应用本身--product)时填写；应用不是组件时，为此单独加一行，生态写 `APPLICATION`。`why no license` 在许可证未知时填写：`not looked up`（查询失败或被关闭）、`looked up, none found`（包仓库和文件里都没写），`not asked: …`（[名称或版本不确定是否公开](network.md#不确定是否公开的-maven-名称)，没有查询）；1.18.0 之前的结果没有区分这几种，写 `not known`。`binwitness.json` 的 `license.looked_up` 和 `license.not_asked` 是同一个意思。

[你指定的产品](candidates.md#应用本身--product)的记录也是 `vulnerabilities.csv` 里的行，`affects` 写有 `product named by the user`。

`vulnerabilities.csv` 的最后几列里有：每个受影响组件的可达性（一行写完），该发现是否只影响开发依赖，以及 `accepted`，即[门禁](gate.md#已接受的风险)得知的接受情况，没用 `--accepted` 时为空。

组件的漏洞没有查询时，`components.csv` 里的计数留空，不写 0。扫描没有查全时，`vulnerabilities.csv` 的最后一行 id 为 `INCOMPLETE`，在 `summary` 列[分类](#不知道的分四类)写明哪些没查，免得把没有发现的表格当成没有问题。

会被表格软件当成公式执行的单元格（如文件名以 `=` 开头）前面加一个撇号。

### `upgrades.csv`

按先后顺序列出要改什么：目标版本、能消除什么、还剩什么及原因。各列见[升级建议](upgrades.md#按顺序列出upgradescsv)。写法与上面两张表相同：UTF-8 带字节顺序标记，不含公式，有内容没查时加一行 `INCOMPLETE`。

### `candidates.csv`

[NVD 候选](candidates.md)，每条记录、每个组件一行。没有查候选时，只有一行写明原因。

### `project-files.json`

扫描目录时才写。里面是文件的摘要，[审阅引用项目的文件](mcp.md#跟扫描时一样的文件)时，binwitness 靠它认出是不是当时扫描的那些。请跟 `binwitness.json` 放在一起，缺了它，这类证据会标成 `unconfirmed`。文件里没有明文的名称和路径，但[名称可以靠猜测来验证](limitations.md#引用项目文件的证据只对这些文件负责)，请跟扫描结果一样保管。

### `requests.jsonl`

扫描向网络上的服务询问了什么、为哪一项询问，每个请求一行。各字段见[一次扫描发送了什么](network.md#一次扫描发送了什么requestsjsonl)。

### `gate.json`

用了 `--fail-on` 或 `--fail-on-kev` 才写：退出状态码，以及[它的依据](gate.md#gatejson)。

### `report.html`

扫描不写这个文件。`binwitness report out` 用 `out` 里的 `binwitness.json` 生成它，不查询任何服务；加 `-o DIR` 写到别处。它是单独一个文件，不引用外部资源，黑白，可以在浏览器里看、打印或转交。开头几行是各项数字，以及漏洞数据的日期，从最旧的来源到最新的来源；联网查询的服务按所用答复中最早的一天计。之后按读者要做的事排列：

1. 不知道的，[分四类](#不知道的分四类)：失败的和关掉的查询，应用自身的情况（有没有用 `--product` 查过它自己的产品公告），没能查询的脚本，名称或版本不明的文件，依赖不在结果里的项目，以及扫描的警告。
2. 要改什么：`upgrades.csv` 里的各步，顺序相同，写明每一步能消除什么、还剩什么及原因，[为什么不用公告写的较低修复版本](upgrades.md#为什么不是较低的版本)（「未取更低版本」），以及还有哪些别的做法。只因另一步的目标才需要做的步骤，缩进在那一步下面。后面是没有能够核实的升级版本的组件，以及已接受的风险。同一条漏洞涉及几个组件时，会在几步里各消除一次，所以各步的数字相加可能多于漏洞总数。
3. 各条漏洞：涉及哪些组件、在哪里、组件是怎样认出来的、哪个版本修复，以及路径搜索的结果。可能与某个组件有关、没有人确认过的记录另列一张表：最严重的 20 条，并写明还有多少条，其余在 `candidates.csv`。[无法归属到模块的公告](candidates.md#无法归属到模块的公告)再列一张表。两张表都不算进漏洞数。
4. 全部组件及许可证，各数据源及日期，所用选项，以及扫描向服务询问了什么。

文件和名称的长列表只列前 20 项，同一个组件的位置只列前 3 处，并写明还有多少项、完整的在 `binwitness.json` 的哪个字段。漏洞、步骤和组件不会截断。

目录里有 `gate.json`、而且说的正是这次扫描时，报告会写上退出状态，并在对应的漏洞旁写明由谁接受、到哪天、理由是什么。助手的[审阅记录](mcp.md#审阅记录)只写有几条、在哪个文件，不写结论。

文件名、包名和公告里的文字无论含有什么，都只当文字显示。看不见的字符和会改变文字方向的字符写成 `\u202e` 这样的形式。页面里没有脚本，页面自带的策略也不让浏览器加载或运行任何内容。

报告默认是英文的，加 `--language zh-CN` 生成中文的，不看系统语言。两种语言的报告在相同的位置有相同的数字、名称和链接。中文报告里，名称、版本、编号、选项和公告自己的文字保持原样；扫描结果里只有英文的内容会标明：报错的原文标「原始诊断」，以前的版本写下、没有代码的句子标「扫描记录原文」。其他命令和其他文件只有英文；换一种语言出报告不需要重新扫描。

措辞和版式在任何版本中都可能调整。供程序读取的是 `binwitness.json`。

### `reviews.json` 和 `reviews.csv`

扫描不写这两个文件。助手的[审阅记录](mcp.md#审阅记录)保存在 `binwitness.json` 旁边的 `reviews.json` 里，`binwitness reviews out -o DIR` 把它们做成表格。再次扫描到同一个目录时，审阅会保留，表格里会写明每条[所引的内容现在是否还一样](mcp.md#重新扫描之后)。

## 结果不完整时

### 不知道的分四类

表格的最后一行、门禁的日志、`gate.json` 的 `gaps` 和 `report.html` 的第一部分，用同样的四种说法给结果没有回答的内容分类，区别在于会带来什么后果：

| 写作 | 是什么 | 门禁 |
|---|---|---|
| `INCOMPLETE, and a gate exits with 4 instead of 0` | 该查组件名称或漏洞而没查成，有文件读不出来，或有名称没有发送：可能有漏洞不在结果里 | 没有要计入的时，状态码是 4 |
| `INCOMPLETE, with no effect on a gate` | 没查成的是别的：许可证、升级目标、依赖关系、与发布件的比对 | 不影响；KEV 目录取不到、又用了 `--fail-on-kev` 时是 4 |
| `NOT KNOWN` | 查过，但判断不出来：没有任何来源认识的 jar、哪个已发布的包里都没有的脚本、打包脚本、没有元数据的 Python 包、没有随构建结果交付的源码所用的库、只有名称没有版本的包、某个 jar 依赖什么 | 不影响 |
| `OUT OF SCOPE` | binwitness 不查，或被要求不查：没有构建的项目和不读取的生态，项目要用而交付物里没有的包，不是来自注册表的包，当成自有的包，[公开名单里没有的 Maven 名称](network.md#不确定是否公开的-maven-名称)，用 `--no-vulns`、`--no-upgrades` 关掉的查询，以及容器镜像里操作系统的软件包 | 不影响 |

每一项给出一个或几个例子，并写明完整清单在 `binwitness.json` 的哪个字段。不同类的数目不能相加，同一个文件可能两类都算。

`OUT OF SCOPE` 不是说这些内容没有问题、不用查。项目要用而交付物里没有的包，安装项目时会装上，它们的漏洞不在结果里；写到这些包的地方都会注明。

门禁的日志不列那些不会漏掉组件的内容：许可证、升级目标、jar 依赖什么、与发布件的比对，以及没用 `--fail-on-kev` 时的 KEV 目录。`gate.json` 的 `gaps` 里这些也有。

### 各行的含义

查询失败时（服务宕机，或 `--offline` 时缓存里没有），有文件读不出来时，或有包因[名字可能不公开](network.md#来自自有包仓库的包)而没有查询时，摘要中会有一行 `INCOMPLETE` 说明哪些没查，`binwitness.json` 的 `summary.incomplete` 给出计数，没查漏洞的组件标有 `vulnerabilities_checked: false`。这些组件漏洞为零的意思是「没查」，不是「没有」。SBOM 和表格也会按上文所述的方式写明。

离线扫描没查成、或名称没有发送时，如果装上某个[本地数据集](datasets.md)就能查，下一行会写出命令：`binwitness db sync osv-pypi installs data that this scan did not have`。门禁的日志和 `report.html` 里也有，`summary.datasets_to_install` 列出这些数据集。

`not asked` 一行统计[没有发送的 Maven 名称和版本](network.md#不确定是否公开的-maven-名称)，因为公开名单里没有它们。扫描仍算查全，不影响退出状态码。没有查询漏洞的组件同样标有 `vulnerabilities_checked: false`，原因写在 `vulnerabilities_not_asked`。`names_not_asked` 列出这些名称，`summary.names_not_asked` 有个数和名单的日期（`public_as_of`）。

答非所问的回答不论状态码是什么，都算查询失败，例如该返回版本列表却返回了代理的登录页，或记录只有半截。这样的回答不进缓存。

`files_not_read` 统计读不了的压缩包、镜像和已安装的包：损坏或加密的、缺了某一层的镜像、本机没有解压程序的 rar 或 7z、疑似解压炸弹。`lockfiles_not_read` 统计没读全或完全没读出来的锁文件：内容被截断、留有合并冲突标记、格式不认识。其中读得出来的部分仍在结果里，警告会点名文件并写明原因。这两类文件都列在 `not_read` 里。读到了、但没有列出任何包仓库的包的锁文件不算在内，列在 `lockfiles_without_packages` 里。用 `--exclude` 排除的不计入。`requirements_not_looked_up` 统计 [requirements 文件](scanning.md#requirements-文件)中没能查到会带来什么的包，它不影响 `--fail-on` 的状态码。

`NOT COVERED` 一行点名依赖完全不在结果里的项目：没有构建的后端、没有锁文件的前端、binwitness 不读取的生态；[没有元数据的 Python 包](scanning.md#没有元数据的-python-包)另起一行。见[不读取的依赖文件](scanning.md#不读取的依赖文件)。

`MISSING` 一行点名这样的包：项目要用它，锁文件或 `node_modules` 里却没有，或只有项目不接受的版本，并给出数目。原因是项目改过之后没有重新生成锁文件，`node_modules` 只交付了一部分，或 [requirements 文件](scanning.md#requirements-文件)只写了项目自己直接用的包。结果里没有它们的那个版本，也没有那个版本的漏洞；`missing_dependencies` 按文件列出它们和要求的范围。

`NO VERSION` 一行统计只知道名字、因此没有查询的内容：没写死版本的依赖（同一项目或其上级目录已有该包的组件时不算）、无法确定版本的包的脚本、来自代码仓库或归档而不是注册表的包。和 `NOT COVERED`、`MISSING` 一样，它不影响退出状态码。

`NOT KNOWN` 一行统计交付物里没有任何东西能说明内容的[打包脚本](scanning.md#随项目拷入的-javascript-文件)；另有一行点名[没有构建文件、也没有构建结果的源码](scanning.md#只交了源码没有构建结果)导入了什么，完整的在 `source_only` 里。两者同样不影响退出状态码。未识别的 jar 在摘要的 `jars` 一行里，其他输出在说明哪些没查时也会列出。

本地 OSV 副本里有记录没读出影响在用的版本、却把受影响版本写成读不了的形式（版本不是文本、范围缺少事件或缺少 `introduced` 事件、该包的条目既没列版本也没给版本范围）时也一样：读不出它不影响这个版本，该包算作没查。条目写的是提交的不算，osv.dev 按版本查询同样查不到它；同一漏洞的另一条记录（互为别名）写明了版本的也不算。

OSV 重复返回翻页令牌时，扫描保留已读到的发现，并标记查询不完整。升级建议需要读全该包公告的所有页面。

## 严重等级与合并

严重等级优先取公告自己给出的等级（GitHub 的评级），没有时按 CVSS v3 向量计算。来自 OpenSSF 恶意包数据源的记录按严重（critical）计。

发现按 CVE 合并，同一漏洞的 GHSA 与 CVE 只计一次。

合并进来的记录只要有一条来自恶意包数据源，发现的 `malicious` 就为真；`affects` 下每个组件另有自己的 `malicious`，升级建议和摘要按它判断，只是与恶意包共用同一 CVE 的包不会被当作恶意包。

每条发现都列出各组件的修复版本；已列入 CISA 已知被利用漏洞目录（KEV）的，注明列入日期。

## 许可证

许可证优先从构件本身取：内嵌的 `pom.xml`、`Bundle-License` 头或 LICENSE 文件。LICENSE 会完整读取，以免漏看附在 GPL 正文之后的例外条款。构件本身没有时，依次查 deps.dev 和已发布的 POM（包括其父 POM）。

合并进其他 jar 的库，先查登记处；登记处没有答案时（例如离线扫描），取随这个库一起合并进来的 `pom.xml` 写的许可证。这份文件写的坐标必须与旁边的 `pom.properties` 一致，交付物里的几份不能写着不同的许可证，也不能有认不出的。这时来源写作 `pom.xml in the jar it is merged into`。

许可证分为以下几类：`permissive`、`weak-copyleft`、`copyleft-with-exception`、`strong-copyleft`、`source-available`、`unknown`。

许可证名称写成 SPDX 编号，并带上原文写明的版本（`The Apache Software License, Version 2.0` 写作 `Apache-2.0`，`New BSD License` 写作 `BSD-3-Clause`）。原文没说明版本或变体的，例如单写一个 `BSD`，保持原样。GPL 原文既没写「only」也没写「or later」的，沿用 SPDX 的旧编号（`GPL-2.0`、`GPL-2.0-with-classpath-exception`），不替原文多说什么。

## 依赖关系图

每个 jar 的依赖取自它自带的 POM（`META-INF/maven/.../pom.xml`）所声明的依赖，加上各级父 POM 里声明的。不带 POM 的 jar（如 Gradle 构建的），只要文件与已发布的一致，就取随它发布的 POM。声明的依赖连到与声明方一起交付的 jar：同在最内层的归档里（war、发行版 zip）、同在一个容器镜像或同一个被扫描的目录里，或者装在声明方内部（Spring Boot jar 的 `BOOT-INF/lib`）。

按 groupId 和 artifactId 匹配，不比较版本，因为交付的版本就是构建选定的版本。test 范围的依赖不算；provided 和 optional 的依赖，交付物里实际带了就算。

合并进某个 jar 的库，依赖取自它在这个 jar 里自带的那份 `pom.xml`。先在合并进同一个 jar 的库里找，找不到再找旁边一起交付的 jar。jar 自己的 `pom.xml` 和这些库的 `pom.xml` 靠各自写明的坐标区分；写明的坐标跟库对不上的 `pom.xml` 不采用。

已发布的 POM 可能在合并时改写过，去掉了现在已经装在里面的依赖。所以这类 jar 的依赖如果只能从已发布的 POM 里读，而读到的又一个都没随交付，就写作不知道。

父 POM 读的是已发布的那份。jar 与已发布的文件一致时，按它的 `pom.xml` 写明的父 POM 去取。其他 jar 以及合并进来的库，`pom.xml` 可能改过，写的父 POM 也可能是你自己的，所以改为取同一坐标已发布的 POM，把它和它的父 POM 声明的依赖加进来。POM 里的 profile，只算对某个 Java 版本及以后全部版本生效的（`[9,)`）；一个都没有时，算默认启用的。自有的 jar（`--first-party-group`），以及扫描没有得出坐标的 jar，不取父 POM。向 Maven Central 只取名称和版本[确知是公开的](network.md#不确定是否公开的-maven-名称) POM，其余的只向 `--maven-repo` 仓库查。

有四种依赖看不到：artifactId 写成属性、而各级 POM 都没定义这个属性的；由属性、文件或操作系统决定是否启用的 profile 里的；合并进来时没带 `pom.xml` 的库的依赖（Gradle 构建的库多数如此）；没有公开发布的父 POM 里声明的。

`binwitness.json` 中，每个组件、每个自有 jar 和未识别 jar 上的 `depends_on` 列出它依赖的对象，用 purl 表示（没有 purl 的 jar 写作 `file:<sha1>`）。`[]` 表示它的依赖一个都没随交付，`null` 表示不知道它依赖什么。同一个组件有多份时，写的是各份依赖的总和。组件上的 `merged_copies` 列出它合并进了哪些 jar（`jar`，SHA-1），以及它在那个 jar 里的 `pom.xml` 声明了哪些依赖（`dependencies`，没带 `pom.xml` 时没有这一项）。

文件和合并进来的库上的 `dependencies` 写明：声明了哪些依赖（`declared`）、取自哪份 POM（`source`）、另外读了哪些已发布的 POM（`also_from`）。有父 POM 没读到时带 `parent_not_read`，这时依赖可能不止这些。

`summary.dependencies` 统计各依赖取自何处，`parents_not_read` 是父 POM 没读全的文件数，其中 `merged_libraries` 单独统计合并进 jar 的库。两份 SBOM 带的是同一张图：CycloneDX 的 `dependencies`，SPDX 的 `DEPENDS_ON`。不知道依赖的 jar 在图中没有条目；每个输入依赖于其中没有被其他 jar 依赖的那些 jar。

<a id="npm-包由谁带入"></a>

## 包由谁带入

有漏洞的 npm 包和 Python 包多数不是项目自己的依赖，而是依赖的依赖，要改的版本在别人手里。对每个有发现的包，binwitness 从锁文件（Python 还包括已安装的环境）里读出谁要求它、要求的范围是什么，以及从项目自己的依赖经过哪条路走到它：

```
  high     CVE-2022-24999       qs 6.7.0, upgrade to 6.16.1, brought in by express@4.17.1
```

`binwitness.json` 里组件的 `introduced_by` 每个锁文件（`lockfile`）或环境（`environment`）一项；用 `-r` 互相引入的 requirements 文件是一起安装的，其他文件列在 `installed_with` 里，这一项说的是它们合起来的内容。每项有：`direct`（项目自己是否直接要求它，文件里看不出来时为 `null`）、`required_by`（要求它的每个包及其声明的范围，`package: null` 表示项目自己）、`paths`（从每个能走到它的项目依赖出发的一条最短路径，运行时依赖在前，最多十条，总数见 `paths_total`）；还有别的包也会带来它、却不在这些路径上时，由 `through` 列出；只经某个 extra 才带来它的包，在看不出装了哪些 extras 时也列在这里。范围是地址的，去掉其中的用户名、密码和查询串。升级建议据此说明目标版本能不能装上：

| 注意事项 | 含义 |
|---|---|
| `within-ranges` | 要求它的各方都接受目标版本，而且找到的每一份都在 `introduced_by` 的范围内：单独更新它即可，文中给出命令（`npm update qs`、`uv lock --upgrade-package jinja2`） |
| `held-by-range` | 有一方声明的范围不含目标版本，文中写明是谁：升级那一方，或用 `overrides`、`resolutions` 固定目标版本（uv 和 pdm 各有自己的设置）。卡住它的就是项目自己的 `overrides` 或 `resolutions` 时，文中写明 |
| `embedded-in-host` | 这一份装在另一个包的发布包里（`npm` 自己的依赖就是这样）：只有那个包发新版才会变 |

### npm

npm 第 2、3 版锁文件、pnpm 的和 yarn 2 以后的都写明了项目自己要求什么；npm 第 1 版和 yarn 1 的要读旁边的 `package.json` 以及它列出的各工作区的。没有 `package.json` 时仍给出 `required_by`。项目用 `overrides`（npm）或 `resolutions`（yarn）给某个包定的版本只写在根 `package.json` 里，读到时列在该项的 `overrides` 中。

pnpm 不记录各包声明的范围，所以隔着别的包的，两条范围注意事项都不给。

### Python

| 来源 | 写明了什么 |
|---|---|
| `poetry.lock`、`pdm.lock` | 谁要求谁，带范围；项目自己要求什么，看旁边的 `pyproject.toml` |
| `uv.lock` | 谁要求谁，包括项目自己；各包声明的范围取自包的元数据 |
| pip-compile 或 uv 生成的 `requirements*.txt` | `# via` 注释里写的谁要求谁；范围同 uv |
| `Pipfile.lock`、`pylock.toml`、其他 `requirements*.txt` | 只有版本；谁要求谁取自包的元数据 |
| 已安装的包 | 随包安装的元数据；pip 有记录时，还有每个包是不是点名安装的 |

已发布版本的元数据从 PyPI 读取，只在计算升级建议时读。有的包查不到要求了什么（只发布了源码包、PyPI 上没有，或用了 `--offline`），这样的包计入 `requirements_unknown`：其中可能还有要求它的，所以不给 `within-ranges`。

只在某个条件下才算数、而文件又定不了的要求（例如限定操作系统），条件写在 `when` 里。环境，或旁边没有项目文件的版本清单里，没有别的包要求的包视为项目自己要的；只要有包查不到要求了什么，`direct` 就为 `null`。

两个生态都不去查中间那个包的新版本是否接受目标版本。
