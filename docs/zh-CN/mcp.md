# MCP 服务

[README](../../README.zh-CN.md) · [English](../mcp.md) · **简体中文**

`binwitness mcp` 通过 [Model Context Protocol](https://modelcontextprotocol.io)（stdio）让 AI 助手发起扫描、阅读结果。需要可选的 SDK（`pipx install "binwitness[mcp]"` 或 `pip install "binwitness[mcp]"`）。

```
binwitness mcp --root ~/deliveries --lookup local
```

## 选项

| 选项 | 作用 |
|---|---|
| `--root DIR` | 允许助手扫描或核对其中文件的目录，可重复。路径（含符号链接）先解析，必须落在某个 root 之内。不给 root 时，只能读取按路径打开的已有结果 |
| `--lookup auto\|local\|online` | 扫描最多能用到的查询方式；单次工具调用只能要求更少，不能更多。`local` 时不发送任何内容，也不提供 `crosscheck`。默认 `auto` |
| `--allow-class-search` | 允许扫描使用会发送类名的 `--class-search`（默认关闭） |
| `--code-access none\|library\|masked\|full` | 允许 MCP 服务向客户端返回多少字节码、配置和本地事实；单次工具调用只能要求更少，不能更多。默认 `none`（不返回任何字节码或配置）。非 `none` 时，`start_scan` 会自动带上 `--keep-code` |
| `--results DIR` | 扫描结果存放位置（默认 `~/.local/share/binwitness/scans`，Windows 上为 `%LOCALAPPDATA%\binwitness\scans`） |
| `--cache-dir`、`--db-dir`、`--maven-mirror`、`--maven-repo`、`--workers`、`--max-age` | 同 `scan` |

## 客户端配置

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

## 工具

| 工具 | 作用 | 发送 |
|---|---|---|
| `start_scan` | 在单独的 `binwitness scan` 进程中扫描 root 下的文件，立即返回扫描编号；同一时间只跑一个 | 按所选查询方式，与 `scan` 相同 |
| `scan_status` | 运行中（已用时间、最后一行进度）、已完成、失败（日志末尾），或 `unreadable`（附 `job.json` 读取错误） | 无 |
| `open_result` | 登记一个之前生成的 `binwitness.json` 并给出概览 | 无 |
| `list_scans` | 结果目录中的扫描，以及本次会话打开的结果。`job.json` 损坏时只将对应扫描标为 `unreadable` | 无 |
| `overview` | 计数、带建议的最严重发现、升级结论、许可证分类，以及按证据来源和佐证情况统计的候选数量 | 无 |
| `list_components` | 每个组件一行，可按文本、严重度、生态、许可证分类或升级结论筛选；每页 20 条，最多 100 条 | 无 |
| `list_unidentified` | 未能识别的 jar、原因、清单提示 `hint`（同时写入 `declared`）、`embedded_coordinates` 及已有的 `same_content_as` 匹配 | 无 |
| `get_component` | 按 purl 或完整名称查一个组件：证据、文件、带修复版本和建议的发现、升级建议、npm 包和 Python 包由谁带入；出现位置按需给出。只给名称的一部分时，列出包含它的名称，不会把其中某个当作答案 | 无 |
| `get_vulnerability` | 一条发现及其 OSV 记录：详情、受影响范围、参考链接；已有审阅记录时一并附带 `reviews` | 本地数据集没有该记录且允许联网时，向 OSV 发送公告编号 |
| `upgrade_plan` | 按严重程度排列的步骤：移除、升级、替换，或为内嵌组件更换宿主；每一步写明能消除什么、还剩什么及注意事项，npm 包和 Python 包还写明由谁带入。一个发布族是一步，`per_member` 只列有自己的目标或还剩发现的成员 | 无 |
| `list_candidates` | 本次扫描的 [NVD 候选](candidates.md)，有未标记组件的排在前面，再按严重程度排列，可按文本（组件、CPE 或 CNA 记录写的产品名）、严重度筛选，或去掉有争议的 | 无 |
| `get_candidate` | 一条候选：截至上次同步的 NVD 记录，NVD 还没配 CPE 时则是 CNA 的记录（状态、描述、CVSS、CWE、参考链接、CNA 及其日期）、它落到的组件及版本范围和由谁判定、每个组件的标记、每个 CPE 是怎么学到的，以及把它当作发现之前要核对什么 | 无 |
| `crosscheck` | 拿另一个扫描工具的导出结果与某次扫描核对归类，完整报告存盘 | 与 `crosscheck` 相同；`--lookup local` 时不提供 |
| `get_chain` | 一条发现及对应组件的可达性调用链，含类信息和每步边的原因（`masked` 时同步脱敏） | 无 |
| `get_class` | 反汇编出的类大纲（字段、注解与方法签名，不含方法体）；受 `--code-access` 限制 | 无 |
| `get_method` | 单个方法的反汇编字节码（按指令偏移分页、限制长度）；受 `--code-access` 限制 | 无 |
| `list_resources` | 列出代码库中收集的应用配置文件（仅 `masked` 与 `full` 可用；`masked` 时非常见路径按代号替换） | 无 |
| `read_resource` | 读取代码库中的单个配置文件（`masked` 下保留结构与白名单值，`full` 下给原文） | 无 |
| `get_facts` | 在本地对代码库运行固定规则检查，返回布尔判断与稳定编号（`F1`、`F2`…），绝不返回原始密钥或配置前缀 | 无 |
| `review_queue` | 规则定不下来、又还没有审阅过的，每个组件一条：有潜在路径的发现、可达性未分析的发现、候选；可按种类、文本或严重度筛选 | 无 |
| `record_review` | 对一条发现或候选、或同一组件的几条一起，追加由助手给出的[审阅记录](#审阅记录)（`call`、`input`、`configuration`、`applies`；`yes`、`no`、`unsure`）到 `<scan dir>/reviews.json`，并核验所引证据 | 证据引用公告原文、本地数据集没有该记录且允许联网时，向 OSV 发送公告编号 |
| `list_reviews` | 列出本次扫描已记录的审阅，可按发现编号、组件、维度或结论筛选 | 无 |

## 每个回答都写明什么

每个关于结果的回答都以 `coverage` 开头：是否每次查询都成功、哪些没识别、没覆盖或没查、哪些查询被关闭、各数据源及其日期、做扫描的和提供服务的 binwitness 版本。

`get_component`、`get_vulnerability` 和 `get_candidate` 由助手逐项调用，只给简短的 `coverage`：是否每次查询都成功、哪些失败、没有查漏洞时哪些查询被关闭、可达性分析是否完整，其余见 `overview`。没有发现的组件仍附数据日期，结论含 `no_path_found` 的回答仍附那次搜索不覆盖的内容。

完整的 `coverage` 还写明结果说明不了什么：没有发现的组件，只表示截至数据日期所用数据中没有针对它的公告，不能证明它没有缺陷；发现的可达性标注只回答应用的类能否调用到受影响的类，并写明依据和不覆盖的内容（`coverage.reachability`，其中 `completeness` 统计未分析的对数、修复提交没读全的对数、有目标或应用没被搜索的对数，以及读不了的类文件和其他文件数）：未发现路径不能证明缺陷不可利用。

影响几个组件的最严重发现，写明可达性答案是对哪个组件说的（`reachability_component`）。升级计划另外写明：不检查与应用的兼容性；Maven 依赖的版本常由 BOM 或父 POM 决定；npm 包可能是依赖的依赖。

候选作为待复核的线索给出，不计入发现，并附上助手对其做初步判断时要核对的要点，只列与该候选已有字段有关的。

列表分页，文件位置只给计数，要求时才列出，以免撑满助手的上下文。

## 代码访问

默认情况（`--code-access none`）下，MCP 服务绝不向客户端返回任何字节码、配置文件或本地事实。调高 `--code-access` 后，助手可以顺着可达性调用链查看反汇编字节码和配置，进一步核实缺陷方法是否真的被调用或受配置影响：

| 级别 | 客户端能读到什么 |
|---|---|
| `none` | 默认——只有元数据、发现、候选和可达性摘要，不含任何代码、配置或本地事实 |
| `library` | 已识别且发布在 Maven Central 的第三方库类的反汇编（纯公开代码），以及库级本地事实（`get_facts` 不带应用方法名） |
| `masked` | 在 `library` 基础上，开放**落在可达性调用链上的应用类**、应用配置文件和 `get_facts`；应用类名、方法/字段名、包名、自有坐标、未识别 jar 名、字符串、大数字和字节数组初始化会被替换为确定性代号 |
| `full` | 代码库中所有类和全部配置文件的原始反汇编与原文，以及未脱敏的事实位置 |

`masked` 的代号有 `C<n>`、`m<n>`、`f<n>`、`P<n>`、`J<n>.ext`、`R<n>.ext`、`K<n>`、`<string:KIND>`、`<number>` 和 `<bytes:N>`。所有既有工具的输出也用同一张映射表清洗。

代码检查读取的是 `binwitness scan --keep-code` 写出的 `<scan dir>/code/`（服务以非 `none` 级别运行时，`start_scan` 会自动开启 `--keep-code`）。

代码访问仅在 jar 的字节与已发布产物匹配（`identical`、`repackaged` 或 `same-artifact`）时，才将其视为公开库代码；未能核对的扫描（`--offline`、未同步数据集时的 `--lookup=local` 或查询失败）会在 `masked` 级别对这类 jar 脱敏并在 `library` 级别拒绝读取，而不是将其当作公开库暴露。合并进应用自己 jar 里的库也是如此：它们与应用自有模块只能靠名称区分，所以名称同样脱敏，除非交付物里某个已发布的 jar 有同一个类。1.10.0 及更早版本为这类 jar 写的代码库按没有处理，请用 `--keep-code` 重新扫描。

在 `--code-access masked` 下打开没有代码库的旧扫描结果时，服务会隐去调用链和入口类名，避免未脱敏的名称外泄。

## 本地事实

`get_facts` 在本地直接对代码库运行固定谓词，不向客户端暴露敏感原文：

- `shiro_cipher_key` 检查配置或代码中设置的 Shiro remember-me 密钥是否命中 22 个常见公开默认密钥（只报 `found` 与 `matches_public_key`，绝不输出密钥字节）
- `log4j_lookups` 检查配置里的 `log4j2.formatMsgNoLookups` / `%m{nolookups}`（同时注明 JVM 启动参数与环境变量不在交付包内）
- `jackson_default_typing` 检查 `ObjectMapper.enableDefaultTyping` / `activateDefaultTyping`
- `fastjson_autotype` 检查 `ParserConfig.setAutoTypeSupport` 并只报 `addAccept` 调用次数，不暴露允许列表前缀

## 审阅记录

只要版本在受影响范围内，binwitness 就会报告，不会因为规则判断不了缺陷在这份交付物里是否要紧就把它去掉。这一步判断可以交给助手，由它记成审阅。`review_queue` 列出还没定的：随产品发布的在仅供开发的之前，已知被利用的和严重的在前，候选在最后。每一条的 `confidence` 写明组件是凭什么认出来的，同一严重度里，只凭[残留的版本号](scanning.md#残留的版本号)认出的（`trace`）排在后面。审阅过的不再列出；未发现路径的发现，只有用 `kind` 指明时才列。

一条审阅用 `yes`、`no` 或 `unsure` 回答一个问题（`aspect`）：

| 维度 | 问题 |
|---|---|
| `call` | 有缺陷的代码是否被调用，而且是按公告所说的方式（带着它点名的参数）？ |
| `input` | 攻击者的输入能否到达？ |
| `configuration` | 配置是否允许？ |
| `applies` | 这条记录说的到底是不是这个组件的这个版本？候选要回答的就是它 |

`yes` 和 `no` 必须引用证据，binwitness 逐条核对后才保存：

| 证据 | 核对什么 |
|---|---|
| `{class, method[, descriptor, at]}`、`{fact}`、`{resource, line}` | 在本次扫描的代码库里，且在本次调用的访问级别允许范围内 |
| `{file, line, text}` | `text` 是被扫描目录中该文件这一行的全部内容（空白多少不计）。`file` 从该目录的名字写起（`app/src/find.js`），或写完整路径。`node_modules` 和 `site-packages` 下的文件也可以引用 |
| `{absent[, in]}` | 没有任何文件以完整单词的形式出现这个名字，出现在注释或构建产物里也算出现。不搜的有：依赖目录、锁文件、`package.json` 的依赖表、`pyproject.toml` / `setup.cfg` / `pom.xml` 一类文件的全部内容、二进制文件和超过 20 MB 的文件，审阅里会记下各有多少。`in` 把搜索限定在某个目录 |
| `{record, text}` | 公告或 CVE 记录里确有这句原文 |
| `{flag}` | 扫描给该候选打过这个标记（或 `corroborated`），或该组件仅供开发（`dev_only`） |

`file` 和 `absent` 不需要 `--keep-code`，npm 和 Python 包都能用。它们要求项目位于某个 `--root` 之下、保持扫描时的目录形式，`masked` 服务上不接受。binwitness 只回答这段文字或这个名字在不在，文件由助手用自己的工具读。它核对的是所引内容属实，不判断这些内容够不够回答问题：拼错的名字同样「不存在」。理由和证据都会保留，供人复查。

按路径打开的扫描结果不记录项目原来放在哪里。如果同名目录在 `--root` 下更深的位置，或者有好几份副本，请写出当时所扫描那一份的完整路径。

如果一个包是由别的包带入的，项目自己的文件说明不了多少。这种情况下，对 `call` 给 `no` 时如果只引用「名字不存在」，会被拒绝，直到证据写明带入它的包怎样使用它，或者那个包同样没被使用；Python 包还要按导入时的名字查（`beautifulsoup4` 导入时叫 `bs4`）；如果引用了项目自己的代码，则保存下来并附上 `caution`。以下情况的 `no` 也会附上 `caution`：扫描不能确定这个包都由谁带入、除项目自己外还有别的包带入它、只搜了项目的一部分。复查助手的判断时，先看带 `caution` 的。

审阅以原子方式追加到本地的 `<scan dir>/reviews.json`（`format: 1`），保存真实名称（`masked` 服务展示时重新脱敏），不改变 binwitness 的可达性标签和发现数量；`get_vulnerability` 和 `get_candidate` 会一并展示。所引那一行的原文只留在这个文件里，不返回给客户端。

`binwitness reviews out` 给出汇总，加 `-o DIR` 则写出 `reviews.csv`：每条审阅一行，旁边是扫描自己对该发现的结论；如果后来的扫描覆盖了当时审阅的那一次，则写 `not in this result`。同一问题再次回答时，先前的答案保留，`latest` 标出以哪一条为准。

## 披露日志

披露日志是 `<scan dir>/disclosures.jsonl`。每当 `get_chain`、`get_class`、`get_method`、`list_resources`、`read_resource` 或 `get_facts` 返回了代码、资源或事实时，在本地追加一行 JSONL，记录 UTC 时间（`time`）、工具名（`tool`）、本次生效级别（`access`）与服务级别（`server_access`）、按真实名称记下的披露条目（`items`：类、方法、资源路径或事实编号），以及返回字符数（`characters`）。该文件只留本地，从不对外发送。
