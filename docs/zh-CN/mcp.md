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
| `start_scan` | 在单独的 `binwitness scan` 进程中扫描 root 下的文件，立即返回扫描编号；同一时间只跑一个。`products` 指定应用在 NVD 里是哪个产品，同 [`--product`](candidates.md#应用本身--product)。`first_party_groups`、`first_party_npm`、`first_party_pypi`、`public_mirrors`、`public_npm` 和 `public_pypi` 指明哪些是自有的、哪些主机和包是公共的，同 [`scan` 的选项](scanning.md#选项) | 按所选查询方式，与 `scan` 相同 |
| `scan_status` | 运行中（已用时间、最后一行进度）、已完成、失败（日志末尾），或 `unreadable`（附 `job.json` 读取错误） | 无 |
| `open_result` | 登记一个之前生成的 `binwitness.json` 并给出概览 | 无 |
| `list_scans` | 结果目录中的扫描，以及本次会话打开的结果。`job.json` 损坏时只将对应扫描标为 `unreadable` | 无 |
| `overview` | 计数、带建议的最严重发现、升级结论、许可证分类，按证据来源和佐证情况统计的候选数量，[用户指定的产品](candidates.md#应用本身--product)的 CVE，以及应用本身有没有按产品查过 | 无 |
| `list_components` | 每个组件一行，可按文本、严重度、生态、许可证分类或升级结论筛选；每页 20 条，最多 100 条 | 无 |
| `list_unidentified` | 未能识别的 jar、原因、清单提示 `hint`（同时写入 `declared`）、`embedded_coordinates` 及已有的 `same_content_as` 匹配；`scripts_that_tell_of_themselves`：没有匹配上的脚本在开头注释里怎么说自己 | 无 |
| `get_component` | 按 purl 或完整名称查一个组件：证据、文件、带修复版本和建议的发现、升级建议、npm 包和 Python 包由谁带入；出现位置按需给出。只给名称的一部分时，列出包含它的名称，不会把其中某个当作答案 | 无 |
| `get_vulnerability` | 一条发现及其 OSV 记录：详情、受影响范围、参考链接；已有审阅记录时一并附带 `reviews`；也可以是用户指定的产品的一条 CVE，附 NVD 的记录。`full` 级别下，`scripts` 给出以脚本文件形式存在的库在哪里、[哪些页面引用了它](#脚本和页面) | 本地数据集没有该记录且允许联网时，向 OSV 发送公告编号 |
| `upgrade_plan` | [`upgrades.csv`](upgrades.md#按顺序列出upgradescsv) 里的步骤，次序相同：移除、升级、替换，或为内嵌组件更换宿主构件，用户指定的产品也在内；每一步写明能消除什么、还剩什么及原因、跨几条版本线，以及注意事项，npm 包和 Python 包还写明由谁带入。一个发布族是一步，`per_member` 只列有自己的目标或还剩发现的成员 | 无 |
| `list_candidates` | 本次扫描的 [NVD 候选](candidates.md)，有未标记组件的排在前面，再按严重程度排列，可按文本（组件、CPE 或 CNA 记录写的产品名）、严重度筛选，或去掉有争议的；并给出[无法归属到模块的公告](candidates.md#无法归属到模块的公告) | 无 |
| `get_candidate` | 一条候选：截至上次同步的 NVD 记录，NVD 还没配 CPE 时则是 CNA 的记录（状态、描述、CVSS、CWE、参考链接、CNA 及其日期）、它落到的组件及版本范围和由谁判定、每个组件的标记、每个 CPE 是怎么学到的，以及把它当作发现之前要核对什么 | 无 |
| `crosscheck` | 拿另一个扫描工具的导出结果与某次扫描核对归类，完整报告存盘 | 与 `crosscheck` 相同；`--lookup local` 时不提供 |
| `get_chain` | 一条发现及对应组件的可达性调用链，含类信息和每步边的原因（`masked` 时同步脱敏） | 无 |
| `get_class` | 反汇编出的类大纲（字段、注解与方法签名，不含方法体）。几个 jar 都有这个类时，`other_copies` 列出它们，用 `unit` 指定其中一个；受 `--code-access` 限制 | 无 |
| `get_method` | 单个方法的反汇编字节码，分页返回（`from_at` 从某个指令偏移接着读）；受 `--code-access` 限制 | 无 |
| `search_code` | [搜索](#搜索代码)代码和配置：方法的调用、对类的引用、字符串、类名、配置项、文件名，`full` 级别还可以搜[脚本和页面](#脚本和页面)里的文本；受 `--code-access` 限制 | 无 |
| `list_resources` | 列出代码库中收集的应用配置文件（仅 `masked` 与 `full` 可用；`masked` 时非常见路径按代号替换）。`kind: "script"` 列出脚本和页面，仅 `full` 可用 | 无 |
| `read_resource` | 读取代码库中的单个配置文件，每行带它在文件里的行号，长文件分页（`masked` 下保留结构与白名单值，`full` 下给原文）；`full` 级别还可以读脚本和页面，用 `line` 和 `character` 指定从哪里读起 | 无 |
| `get_facts` | 在本地对代码库运行固定规则检查，返回布尔判断与稳定编号（`F1`、`F2`…），绝不返回原始密钥或配置前缀 | 无 |
| `review_queue` | 规则定不下来、又还没有审阅过的，每个组件一条：有潜在路径的发现、可达性未分析的发现、候选；可按种类、文本或严重度筛选。全部答完以后，会写明还有多少条 `unsure` 可以[再看一轮](#unsure-再看一轮) | 无 |
| `record_review` | 对一条发现或候选、或同一组件的几条一起，追加由助手给出的[审阅记录](#审阅记录)（`call`、`input`、`configuration`、`applies`；`yes`、`no`、`unsure`）到 `<scan dir>/reviews.json`，并核验所引证据；`unsure` 可以注明缺什么；用 `recheck` 对一条 `unsure` 重新作答 | 证据引用公告原文、本地数据集没有该记录且允许联网时，向 OSV 发送公告编号 |
| `list_reviews` | 列出本次扫描已记录的审阅，可按发现编号、组件、维度、结论、缺什么或证据现在的状态筛选，也可以用 `to_recheck` 只列可以再看一轮的；每条都写明[所引内容现在是否还一样](#重新扫描之后) | 无 |

## 每个回答都写明什么

每个关于结果的回答都以 `coverage` 开头：是否每次查询都成功、哪些没识别、没覆盖或没查、有几个 Maven 名称因为[公开名单里没有而没有查询](network.md#不确定是否公开的-maven-名称)（`not_asked`，只给个数）、哪些查询被关闭、各数据源及其日期、做扫描的和提供服务的 binwitness 版本。

`get_component`、`get_vulnerability` 和 `get_candidate` 由助手逐项调用，只给简短的 `coverage`：是否每次查询都成功、哪些失败、没有查漏洞时哪些查询被关闭、可达性分析是否完整，其余见 `overview`。没有发现的组件仍附数据日期，结论含 `no_path_found` 的回答仍附那次搜索不覆盖的内容。

完整的 `coverage` 还写明结果说明不了什么：没有发现的组件，只表示截至数据日期所用数据中没有针对它的公告，不能证明它没有缺陷；发现的可达性标注只回答应用的类能否调用到受影响的类，并写明依据和不覆盖的内容（`coverage.reachability`，其中 `completeness` 统计未分析的对数、修复提交没读全的对数、有目标或应用没被搜索的对数，以及读不了的类文件和其他文件数）：未发现路径不能证明缺陷不可利用。

影响几个组件的最严重发现，写明可达性答案是对哪个组件说的（`reachability_component`）。升级计划另外写明：不检查与应用的兼容性；Maven 依赖的版本常由 BOM 或父 POM 决定；npm 包可能是依赖的依赖。

目标版本高于公告写的某个修复版本时，`lower_fixed_versions` 逐行写明[为什么不用它](upgrades.md#为什么不是较低的版本)，只写离目标最近的五个，全部的在 `binwitness.json` 里。

候选作为待复核的线索给出，不计入发现，并附上助手对其做初步判断时要核对的要点，只列与该候选已有字段有关的。

列表分页，文件位置只给计数，要求时才列出，以免撑满助手的上下文。

## 代码访问

默认情况（`--code-access none`）下，MCP 服务绝不向客户端返回任何字节码、配置文件或本地事实。调高 `--code-access` 后，助手可以顺着可达性调用链查看反汇编字节码和配置，进一步核实缺陷方法是否真的被调用或受配置影响：

| 级别 | 客户端能读到什么 |
|---|---|
| `none` | 默认——只有元数据、发现、候选和可达性摘要，不含任何代码、配置或本地事实 |
| `library` | 经核对确已发布在 Maven Central 的第三方库的全部类（纯公开代码），以及库级本地事实（`get_facts` 不带应用方法名） |
| `masked` | 在 `library` 基础上，开放**落在可达性调用链上的应用类**、应用配置文件和 `get_facts`；应用类名、方法/字段名、包名、自有坐标、未识别 jar 名、交付物里的文件夹名和文件名、字符串、大数字和字节数组初始化会被替换为确定性代号 |
| `full` | 代码库中所有类的原始反汇编，全部配置文件、脚本和页面的原文，以及未脱敏的事实位置 |

`masked` 的代号有 `C<n>`、`m<n>`、`f<n>`、`P<n>`、`J<n>.ext`、`R<n>.ext`、`K<n>`、`<folder<n>>`、`<file<n>>.ext`、`<string:KIND>`、`<number>` 和 `<bytes:N>`。所有既有工具的输出也用同一张映射表清洗，代号可以直接用在下一次提问里。`<name>` 代表没有单独编号的名称，例如警告里的；`<mirror<n>>` 代表软件包镜像的主机名。

`masked` 级别下原样显示的，只有别人已经公开的名称：类名要在 Java 平台或交付物里某个已发布的库中确有其类，只是开头与平台的包相同的（`javax.acme`）不算；配置项、标签、配置节和文件名要在 binwitness 收录的常见框架与格式名单里。其余一律当作应用自己的名称替换，因此不太常见的库的配置项也可能被替换，在 `full` 级别可以看到。`web.xml` 给已发布库的 servlet 或 filter 设的参数，只要这个库自己的代码里有这个名称，就显示参数名，值仍然替换；如果不能确定某个 servlet 或 filter 的类属于谁，这个文件里的参数名就一个都不显示。binwitness 自己的说明文字、公告和 CVE 记录的原文不替换。如果应用的顶层包恰好与 binwitness 给出的某个取值同名（如 `file`、`bytecode`），这个取值也会被替换，从代号出现的位置可以猜出它代表什么。

文件位置、警告和 jar 声明的依赖坐标也是同样的规则，只有确知是公开的名称才显示：每份交付物都有的文件夹（`WEB-INF`、`lib`、`node_modules`），框架或包管理器规定的文件名（`web.xml`、`pom.xml`、`package-lock.json`），以及与扫描认出的已发布软件包同名的 jar、脚本和包。因此，不在 jar 里的文件显示成 `<folder1>/<folder2>/package-lock.json` 这样。这类文件如果不是框架规定的，凡是含有非公开内容的行都整行替换，因为启动脚本里一行的第一个词也可能是名称。有两类名称仍然原样显示：

- 项目文件、锁文件或已安装的包写明的 npm 和 Python 包名。文件写明包来自[不确定是公共的主机](network.md#来自自有包仓库的包)，或项目旁边的归档、代码仓库，名称也不确定是公开的，则换成代号。自己的包请在扫描时用 `--first-party-npm` 和 `--first-party-pypi`（`start_scan` 的 `first_party_npm` 和 `first_party_pypi`）指明：它们不列为组件，由它们带入别的包时，名称换成代号。
- 客户端自己说过的内容，以及 `list_scans` 和 `start_scan` 里服务的 `--results` 和 `--root` 目录，客户端要靠它们发起扫描。请不要用客户的名称给这些目录命名。

代码检查读取的是 `binwitness scan --keep-code` 写出的 `<scan dir>/code/`（服务以非 `none` 级别运行时，`start_scan` 会自动开启 `--keep-code`）。其中有应用的类（同一个 jar 里有几份同名类时每份都存）、交付物里任何位置的[配置文件和启动脚本](#配置)、整个保存的已发布库（jar 合计以 512 MiB 为限），以及[脚本和页面](#脚本和页面)。单个配置文件最大存 8 MiB。没存下的会记录在案，搜索时会说明。

旧版本写的代码库仍可打开。1.17.0 之前的没有存程序目录以外的配置文件和启动脚本，所以搜索配置没有结果时不算完整，在 jar 为较新 Java 准备的类里按名称找类也不算完整；那次扫描有压缩包没读到时，它也没有记下来，所以任何搜索都不算完整。1.16.0 之前的没有脚本和页面；1.12.0 之前的只有发现所涉及的库类，所以在其中的搜索都不算完整。1.17.0 写的代码库，旧版 binwitness 打不开。

代码访问仅在 jar 的字节与已发布产物匹配（`identical`、`repackaged` 或 `same-artifact`）时，才将其视为公开库代码；未能核对的扫描（`--offline`、未同步数据集时的 `--lookup=local` 或查询失败）会在 `masked` 级别对这类 jar 脱敏并在 `library` 级别拒绝读取，而不是将其当作公开库暴露。合并进应用自己 jar 里的库也是如此：它们与应用自有模块只能靠名称区分，所以名称同样脱敏，除非交付物里某个已发布的 jar 有同一个类。1.10.0 及更早版本为这类 jar 写的代码库按没有处理，请用 `--keep-code` 重新扫描。

如果应用自己的模块也发布在 Maven Central 上，扫描会把它们当作第三方库：这样就没有自有代码，没有从自有代码出发的调用链，`masked` 也不会替换其中任何名称。扫描时请用 `--first-party-group`（`start_scan` 的 `first_party_groups`）指明哪些是自己的。

在 `--code-access masked` 下打开没有代码库的旧扫描结果时，服务会隐去调用链和入口类名，避免未脱敏的名称外泄。坐标、jar、文件夹和文件名在这里同样换成代号，审阅记录里的也是。

在 `masked` 级别，客户端拿名称去猜，从回答里得不到任何信息：猜对和猜错的回答一样，把猜的名称接在代号后面（`C1.guess`）也是如此。

## 搜索代码

`search_code` 回答调用链回答不了的问题：某样东西到底有没有。参数是 `kind` 和 `query`：

| 种类 | 查什么 | 查询写法 |
|---|---|---|
| `call` | 方法的调用，包括通过它的子类、父类或接口发起的，`through` 写明是哪一种 | `org.example.Foo.bar`；只查一个重载时写 `org.example.Foo.bar(java.lang.String, int)` 或 `org.example.Foo.bar(Ljava/lang/String;I)V`；构造方法写 `org.example.Foo(int)` 或 `org.example.Foo.<init>` |
| `type` | 对一个类的所有引用：创建、继承、调用、用作注解、写在字符串或配置文件里 | `org.example.Foo`，内部类写 `org.example.Foo$Bar` 或 `org.example.Foo.Bar` |
| `string` | 代码里的字符串常量；查类或包请用 `type`，代码里它们不是字符串 | 文本的一部分 |
| `class` | 按名称找类，库里的也找；低于 `full` 时只找已发布库里的 | 名称的一部分 |
| `config` | 应用的[配置文件和启动脚本](#配置)里的行；`max-http-size` 和 `maxHttpSize` 算同一个名称 | 一行的一部分 |
| `file` | 按名称找文件 | 名称的一部分 |
| `script` | [脚本和页面](#脚本和页面)里的文本，仅 `full` 可用 | 照文件里的原样写 |

写法不适用于该种类的查询会被拒绝，以免被当成“没有搜到”，例如类名缺包名、名称中间带 `*`、文本带引号。查询的方法所在的类不在交付物里（例如 Java 平台的类），而代码里只有带其他参数的调用时，也会拒绝，并列出实际有的参数。只有写出带返回类型的完整描述符，才会得到“没有这样的调用”的回答。只是写法不同的名字，例如源文件路径（`src/main/java/org/example/Foo.java`）、注解写法（`@org.example.Foo`）、大小写写错，会按它指的那个类处理，或者拒绝并给出正确写法。`notes` 写明查询是按哪种读法处理的。

不写 `unit` 时搜索应用自己的代码和文件；`unit: "libraries"` 搜索全部库；写 jar 的文件名、purl 或 `group:artifact` 则只搜那一个。

每个回答都写明搜到了什么程度：

- `searched`：读了多少个类和文件
- `not_searched`：哪些没读、为什么（太大、损坏、不在代码库里、超过 60 秒），各有多少个；`names` 列出前 20 个的名称，低于 `full` 时只列已发布库里的。没打开或没读完整的压缩包（安装包、损坏的 zip、没有解压工具的 `.7z`）对所有搜索都算，只搜一个 jar 时除外，因为要找的东西可能就在里面。指定了 `unit` 的 `call`、`type`、`string` 搜索一次只做一个，排队的时间不计入
- `complete`：范围内是否全部读过。什么都没读到时一定不是完整的：只有页面的 jar 里搜不到某个字符串，说明不了什么。对 `call` 来说，还要知道各个类继承了什么：同名方法如果是在父类不在交付物里的类上调用的，会列在 `may_be_related`
- `cannot_see`：读代码看不出来的，例如反射调用

因此 `found: false` 只有和 `complete: true` 一起才有意义，而且只对那个范围成立。

多版本 jar（multi-release）为较新 Java 准备的类也会搜索，它们的 `unit` 以所在目录结尾，例如 `example-1.0.jar!/META-INF/versions/17`，`get_class` 和 `get_method` 可以直接使用。被排在前面的同名类挡住、Java 不会加载的那一份类也会搜索，命中时由 `shadowed` 写明，它不能说明代码会运行。同一个 jar 里有两个路径相同、内容不同的配置文件时，搜索 Java 实际读取的那一个，并把结果标为不完整。

Spring Boot 的 jar 里负责启动的类（`org.springframework.boot.loader`）与库一起搜索。1.15.0 之前的版本没有把它们存入代码库，对这样的扫描结果，`notes` 会说明这一点。

低于 `full` 时，`call` 和 `type` 只接受已发布库和 Java 平台的类，`config` 搜索的是 `read_resource` 所展示的内容，`file` 只接受框架规定的文件名（`web.xml`、`logback.xml`），`class` 只找已发布库的类，`string` 只用于库。因此在这两档不写 `unit` 查 `class` 而没找到时，回答不算完整：`not_searched` 写明应用自己的类没有看，`record_review` 也不接受把它当作“没有这个类”的证据。命中处如果在调用链以外的应用代码里，同样算搜到，由 `hits_not_shown` 给出所在的 jar，不给位置。`library` 级别只搜索库。

### 配置

`config` 搜索读的是应用自己的、以及交付物里不在任何 jar 中的下列文件：

- 以 `.xml`、`.properties`、`.yml`、`.yaml`、`.json`、`.conf`、`.cfg`、`.cnf`、`.config`、`.ini`、`.toml`、`.env` 结尾的文件，`.env.production` 这类文件，以及 Java 和 Spring 要读的 `MANIFEST.MF`、`META-INF/services` 里的服务声明、`.factories` 和 `.imports`
- 启动程序用的文件：`.sh`、`.bash`、`.bat`、`.cmd`、`.ps1`、`.service`、`.options`、`.vmoptions`、`.policy`、`Dockerfile`、`Procfile`，以 `#!` 开头、没有扩展名的文件，以及可以直接运行的 jar 开头的那段脚本
- 上述文件的样例和旧版，例如 `application.yml.example`、`log4j2.xml.bak`
- `etc/default`、`etc/sysconfig`、`etc/conf.d` 下的所有文件，不论叫什么名字：系统服务的启动参数就写在这些地方

不在 jar 里的合计最多存 16 MiB，先存程序自己的，再从小到大存其余的，镜像里 `/etc` 下的最后存。总量超过 32 MiB 时，只在扫描先遇到的 32 MiB 里挑选。放不下、太大或读不了的列在 `not_searched` 里，打不开的压缩包也列在那里。符号链接如果叫这类名称，就读它指向的文件；交付物里没有那个文件时，链接列在 `not_searched` 里。

有两类文件没读但不算缺口，搜不到结果时由 `notes` 写明数量：一类是其他种类的文件，先列可能含有配置的，再列通常不含配置的（`.css`、`.md`）；另一类属于交付物里安装好的东西，即镜像里系统自带的文件（`/etc` 除外，那里的会读）、Java 运行时的文件、npm 和 Python 包的文件。以这种搜索为依据的审阅会把这两个数量一起存下来。

`kind: "file"` 能找到交付物里所有文件的名称，没有保存内容的也在内。命中带 `resource` 的，才能用 `read_resource` 打开；对不带的，`read_resource` 会回答交付物里有这个文件、但没有保存内容，记录了原因的一并写明。低于 `full` 时，只对框架规定的文件名这样回答。`full` 级别还可以按文件在交付物里的位置读取，如 `shop.war!/WEB-INF/classes/app.yml`。

### 脚本和页面

jQuery 这类库的缺陷要不要紧，取决于调用它的页面和脚本。`--code-access full` 时，助手可以搜索和阅读它们：交付物里任何位置、以 `.js`、`.mjs`、`.cjs`、`.html`、`.htm`、`.xhtml`、`.jsp`、`.jspx`、`.jspf`、`.tag`、`.tagx`、`.ftl`、`.ftlh`、`.vm`、`.vue` 结尾的文件，交付物里有没有 Java 都可以。其他级别下不透露任何相关内容，连有没有都不说。可达性分析不读这些文件。

- `get_vulnerability` 和 `review_queue` 在 `scripts` 里写明有漏洞的库是哪个文件，在 `static_references` 里列出用 `src=` 引用它的页面。没有找到引用，不代表没有使用：标签库、模板或加载器都可能把它放进页面。
- `search_code` 用 `kind: "script"` 搜索一段文本，不支持通配符或正则。每个命中给出行号 `line`（从 1 数起）、行内位置 `character`（从 0 数起），以及同一行里前后各至多 200 个字符，因此压成一行的文件也能看。没有完全一致的文本时，只有大小写、空格或引号不同的也会列出，并在 `notes` 里说明。不写 `unit` 时搜索应用自己的文件，写 `"libraries"` 搜索认出来的公开库的文件；也可以把某个文件、目录或压缩包写成 `unit`，写法与命中里给出的位置相同。
- `read_resource` 用 `line` 和 `character` 从那个位置读起。

文件按它在交付物里的完整位置区分：`shop.war!/js/a.js` 和 `shop.war!/WEB-INF/classes/js/a.js` 是两个文件。提问时只写结尾一段（如 `js/a.js`）也可以，前提是只有一个文件以它结尾。zip 里有两个路径相同的文件时，存后一个，与解压的结果一致。

单个文件最大存 8 MiB。交付物里有 Java 代码时，这些文件合计不超过代码库其余部分的二十分之一，不足 8 MiB 的按 8 MiB 算，而且不超过交付物本身的大小；没有 Java 代码时以 64 MiB 为限。放不下时，先存有漏洞的库的文件，再存应用自己的，然后是与有漏洞的库放在一起的，其他公开库的最后存。已安装的 npm 包如果没有已知漏洞，也没有依赖有漏洞的包，就完全不存。没存下的列在 `not_searched` 里；搜索只要可能漏掉内容，就不会标为 `complete`。

## 本地事实

`get_facts` 在本地直接对代码库运行固定谓词，不向客户端暴露敏感原文：

- `shiro_cipher_key` 检查配置或代码中设置的 Shiro remember-me 密钥是否命中 22 个常见公开默认密钥（只报 `found` 与 `publicly_listed`，绝不输出密钥字节）。没有认出密钥配置时，`note` 按 `shiro-core` 的版本说明不配置会怎样：1.2.5 之前用库里自带的默认密钥，那是公开的；1.2.5 起每次启动随机生成
- `log4j_lookups` 检查配置里的 `log4j2.formatMsgNoLookups` / `%m{nolookups}`（同时注明 JVM 启动参数与环境变量不在交付物内）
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

`call` 在什么情况下可以答 `no`：在应用里和 `unit: "libraries"` 里，把有缺陷的方法的调用方一层层往上查，每一次搜索都是 `complete`，查到头既没有应用自己的类，也没有配置里点名的类。搜索看不到反射，把它写进 `assumes`，不必因此答 `unsure`。经由 JDK 转手的不算查到头，例如服务声明（`META-INF/services`）、SPI 和反序列化。

`yes` 和 `no` 必须引用证据，binwitness 逐条核对后才保存：

| 证据 | 核对什么 |
|---|---|
| `{class, method[, descriptor, at, unit]}`、`{fact}`、`{resource, line}` | 在本次扫描的代码库里，且在本次调用的访问级别允许范围内；该级别不显示的行不能引用。几个 jar 里的同名类内容不同时，要用 `unit` 指明是哪一个 |
| `{resource, line, text}` | `text` 是代码库里某个[脚本或页面](#脚本和页面)这一行的一部分，与文件里一字不差，16 到 1000 个字符。同样的文本在文件里出现多次时，会要求引用更长的一段，直到整行。仅 `full` 可用 |
| `{search: {kind, query[, unit]}, found}` | 重新执行一次 `search_code`，结果必须相同。`found: false` 只有在搜索完整、而且确实读过内容时才接受。审阅里会记下搜索范围和读了多少，`config` 搜索还会记下有多少文件没读 |
| `{file, line, text}` | `text` 是被扫描目录中该文件这一行的全部内容（空白多少不计），超过 1000 个字符的行可以只引用其中一字不差的一段，而且这个文件[跟扫描时一样](#跟扫描时一样的文件)。`file` 从该目录的名字写起（`app/src/find.js`），或写完整路径。`node_modules` 和 `site-packages` 下的文件也可以引用 |
| `{absent[, in]}` | 没有任何文件以完整单词的形式出现这个名字，出现在注释或构建产物里也算出现。不搜的有：依赖目录、锁文件、`package.json` 的依赖表、`pyproject.toml` / `setup.cfg` / `pom.xml` 一类文件的全部内容、二进制文件和超过 20 MB 的文件，审阅里会记下各有多少。`in` 把搜索限定在某个目录。扫描在该范围内读过的文件必须全都[跟扫描时一样](#跟扫描时一样的文件) |
| `{record, text}` | 公告或 CVE 记录里确有这句原文 |
| `{flag}` | 扫描给该候选打过这个标记（或 `corroborated`），或该组件仅供开发（`dev_only`） |

`file` 和 `absent` 不需要 `--keep-code`，npm 和 Python 包都能用。它们要求项目位于某个 `--root` 之下、保持扫描时的目录形式，`masked` 服务上不接受。binwitness 只回答这段文字或这个名字在不在，文件由助手用自己的工具读。它核对的是所引内容属实，不判断这些内容够不够回答问题：拼错的名字同样「不存在」。理由和证据都会保留，供人复查。

搜索没有结果，只说明那样东西不在，不说明缺陷需要它。只凭这类搜索给出的 `no` 会被拒绝，还要引用公告原文（`{record, text}`）或其他证据；保存时附上 `caution`，写明这种搜索看不到什么。一次审阅几个漏洞时，每个漏洞都要满足这一条，有一个缺证据就全部不保存。

组件是从脚本文件认出来的，对 `call`、`input` 或 `configuration` 给 `no` 时，至少要有一条能看到实际内容的证据：脚本、页面或配置文件里的一行，代码，或本地事实。公告、README 之类的说明文字、标记、名字不存在、搜索（不论有没有结果），单独用或合在一起都不够。

一条发现之所以列出，是因为包和版本落在公告所列的受影响范围内。公告正文点名的产品或平台可能更窄，例如只写了最初报告时的那个产品。它可能是缺陷成立的条件，也可能只是举例，binwitness 不替人判断是哪一种：`get_vulnerability` 在正文旁边写明这一点；对发现给 `no` 时，如果只引用了公告原文或标记，保存时会附上 `caution`。

如果一个包是由别的包带入的，项目自己的文件说明不了多少。这种情况下，对 `call` 给 `no` 时如果只引用「名字不存在」，会被拒绝，直到证据写明带入它的包怎样使用它，或者那个包同样没被使用；Python 包还要按导入时的名字查（`beautifulsoup4` 导入时叫 `bs4`）；如果引用了项目自己的代码，则保存下来并附上 `caution`。以下情况的 `no` 也会附上 `caution`：扫描不能确定这个包都由谁带入、除项目自己外还有别的包带入它、只搜了项目的一部分。复查助手的判断时，先看带 `caution` 的。

### 跟扫描时一样的文件

两份交付物常常解压成同名目录，其中一份的内容不能作为另一份扫描结果的证据。因此扫描目录时，binwitness 会给项目自己的每个文件，以及有发现或候选的 npm、Python 包和带入它们的包里的文件各存一个摘要，放在扫描结果旁边的 `project-files.json` 里。`file` 和 `absent` 都要跟它核对：

- 引用一行：该文件就是当时扫描的那个，才接受，目录现在放在哪里、叫什么名字都可以。文件改过、不在了，或者是扫描之后才有的，证据会被拒绝。路径经过链接时，审阅里记的是链接指向的那个文件。
- 名字不存在：扫描在该范围内读过的文件全都没变，而且都没有这个名字，才接受。之后新增的文件不能顶替缺少的文件；其中出现了这个名字，同样会被拒绝，并写明扫描没有读过该文件。依赖目录里只能搜索存有摘要的包。
- 范围内有读不了的文件或目录时，名字可能就在里面，证据会被拒绝：用 `in` 缩小范围，或者换一个有权读取的用户运行服务。超过 20 MB 的文件和指向项目之外的链接只计数。
- `--root` 下有好几份副本时，搜索跟扫描时一样的那些，与 `--root` 的先后顺序无关。写完整路径则只认那一处，到下一次扫描之前，这条审阅也只跟那一份比较；目录在 `--root` 下更深的位置，或者扫描之后改了名，请写完整路径。从目录原来的名字写起的路径（如 `app/src/find.js`）指现在叫这个名字的目录，或者改名后由 `--root` 直接给出的那个目录。审阅里的文件一律按扫描时的名字显示。

被拒绝后，请指明当时扫描的那个目录，或者重新扫描手头这一个。

没有摘要可以核对时，证据照样保存，标上 `unconfirmed: true` 并附 `caution`。这样的情况有两种：所引的行属于没有存摘要的包（项目自己的文件须全部位于 `--root` 之下，而且跟扫描时一样）；扫描结果由 1.13.0 或更早的版本写出，或者 `project-files.json` 丢失、损坏，这时所有的行和名字都是如此。这样的证据有可能来自另一个同名目录。这个标记在各访问级别都显示，在 `reviews.csv` 里也占一列。

### `unsure` 缺什么

`unsure` 可以注明有了什么就能定下来，这样要去问运维方的问题，就能跟助手拿不准的分开：

- `missing`：`deployment`（那边怎么运行、怎么设置）、`unreadable`（有代码或文件读不到）、`advisory`（公告没写清缺陷要什么条件），或 `other`（其他，在理由里写明）。只有 `unsure` 可以带。
- `assumes`：用一句话写明答案取决于部署的哪个前提，例如「管理端口能从外部访问」。`yes` 和 `no` 也可以带。

两项都不是必填。两项都没有的 `unsure` 照样保存，回答里会提示一句。它们在 `reviews.csv` 里各占一列，`list_reviews` 可以按 `missing` 筛选。

### `unsure` 再看一轮

有些 `unsure` 只是因为看漏了东西。队列里的都答完以后，`review_queue` 会在 `unsure_to_look_at_again` 里写明还有多少条可以再看、各缺什么。用 `list_reviews` 的 `to_recheck` 列出它们：每个问题只取最近一次回答，不含缺 `deployment` 的、已经再看过一次的，以及证据[变了](#重新扫描之后)的（这些本来就在队列里）。用 `record_review` 的 `recheck` 重新作答，新的审阅在 `recheck_of` 里记下原来那一条。

- 换一个会话来做，每次十来条。给出原答案的会话容易照样再答一遍。
- 原来的理由只是线索，不是证据。公告和代码都要重新看。
- 改成 `yes` 或 `no` 时，理由里写明哪条证据是新的，或者上次漏看了什么。
- 没有新的依据，`unsure` 仍然是正确答案。部署情况只能靠猜的，保持 `unsure`。

### 重新扫描之后

审阅会存下所引内容的摘要值。后来的扫描写进同一个目录，或者项目的文件改动之后，`evidence_now` 说明这些内容现在怎样：

| `evidence_now` | 含义 |
|---|---|
| `unchanged` | 组件的文件、扫描对这条发现的结论、所引的每一项都没变 |
| `changed` | 至少有一项变了，或者扫描在这个组件上不再报这个漏洞；`evidence_now_because` 写明是哪一项 |
| `not_checkable` | 没有发现变化，但有的内容比不了；`evidence_now_because` 写明原因 |
| `not_compared_yet` | 这一次调用的时间用完了；再问一次，会接着往下比 |

方法比的是字节码、异常处理、注解和其中的 lambda，不比行号。所引的行可以在文件里挪位置，但不能换到别的键、代码块或元素下面。有些格式 binwitness 了解得不够，判断不了这一点，比如 shell 脚本、模板、HOCON、SQL、Dockerfile、PHP 和 C：整个文件一点没改，才算没变；那一行不见了，算 `changed`；其余情况是 `not_checkable`。从脚本或页面引用的文本在同一个文件里查找：还在就是 `unchanged`，在哪一行都可以；不在了就是 `changed`。搜索会重新执行，查「名字不存在」的也一样。项目文件里的行和名字、公告原文，不管有没有重新扫描，每次都重新核对。核对时不联网：本地数据集和缓存里都没有的公告，结果是 `not_checkable`。1.12.0 及更早版本记下的审阅、没有引用证据的审阅、引用了代码而现在这次扫描没有代码库的审阅，也是 `not_checkable`。

项目的文件必须是现在这次扫描读过的那些，才拿来比较。没有 `--root` 指向它们，或者找到的是另一份副本时，结果是 `not_checkable`，`evidence_now_because` 写明是哪种情况。带 `unconfirmed` 证据的审阅不会是 `unchanged`：发现不同就是 `changed`，否则是 `not_checkable`。

`unchanged` 不是对结论的确认。它只说明所引的内容没变，不说明结论仍然成立，比如所引的方法多了一个新的调用方，这里看不出来。如果 `no` 的依据是没有代码调用某个方法，请引用那次没有结果的搜索（`found: false`）：它会重新执行，多出来的调用就能看到。

某条发现最近一次回答的证据变了（`changed`），`review_queue` 会把它重新列出，并在 `evidence_changed_for` 里写明要重答哪几个问题。这些发现排在所属组件那一条的最前面，不论多少都全部列出。新扫描里是 `no_path_found` 的也会列出，而平时队列不含这一类。各种状态分别有多少条，见 `reviews_of_an_earlier_scan`。`not_checkable`、还没比完、带 `unconfirmed` 和没有引用证据的回答算已经答过，不会重新列出；`not_confirmed` 给出它们的数量，`of_these_not_confirmed` 按类别给出。用 `list_reviews` 的 `evidence_now` 可以列出处于某一状态的最近一次回答。

通过 MCP 启动的扫描每次都写进新目录，所以这里说的是用 `binwitness scan` 反复写到同一个 `-o` 目录的结果。

### 审阅存在哪里

审阅以原子方式追加到本地的 `<scan dir>/reviews.json`（`format: 2`），保存真实名称。访问级别低于写入时级别的服务只显示结论，不显示理由，也不显示该级别读不到的证据。审阅不改变 binwitness 的可达性标签和发现数量；`get_vulnerability` 和 `get_candidate` 会一并展示。所引项目文件那一行的原文和摘要值只留在这个文件里，不返回给客户端；从脚本或页面引用的文本和它的位置，只在 `full` 级别返回。`format: 1` 的文件照常能读，追加下一条审阅时变成 `format: 2`，之后 1.12.0 及更早版本会拒绝读取它。

`masked` 级别的服务只显示在 `masked` 级别写下的理由、`assumes` 和 `caution`，因为别的级别写的文字里可能有本次扫描不认识的名称。出于同样的原因，针对先前扫描的审阅里，凡是本次扫描没有的名称都显示为 `<withheld: …>`。所引的项目文件的路径，除 `masked` 外各级别都显示。

记录审阅的过程中，如果有扫描写入该目录，或所引的文件被改动，这条审阅会被拒绝，什么都不保存，重新提交即可。

`binwitness reviews out` 给出汇总，加 `-o DIR` 则写出 `reviews.csv`：每条审阅一行，旁边是扫描自己对该发现的结论；如果后来的扫描覆盖了当时审阅的那一次，则写 `not in this result`。`evidence now` 和 `evidence now because` 两列与 `evidence_now` 的内容相同；证据带 `unconfirmed` 标记的，`cites unconfirmed files` 一列写 `yes`。审阅引用了项目自己的文件时，用 `--root DIR` 指明项目所在的目录；公告不在默认位置时，用 `--cache-dir` 和 `--db-dir` 指明。审阅不能删除。要更正一条，就把同一个问题再答一次（两边都没有证据就答 `unsure`），以后一次的答案为准；先前的答案保留，服务的回答里用 `superseded_by` 写明被哪一条取代，表格里则没有 `latest` 标记。

这张表是给最终把关的人用的底稿，每一次回答都在里面。建议这样看：

1. 先筛 `latest` 为 `yes` 的行，其余是已被后来的回答取代的。
2. 再看 `evidence now`。`changed` 的要重新判断；`not_checkable` 的，以及 `cites unconfirmed files` 为 `yes` 的，要人工确认证据确实出自这份交付物。
3. 剩下的先复核结论是 `no` 又带 `caution` 的：它们排除了一条发现，而 `caution` 写明了证据没能说明什么。

## 披露日志

披露日志是 `<scan dir>/disclosures.jsonl`。每当 `get_chain`、`get_class`、`get_method`、`search_code`、`list_resources`、`read_resource` 或 `get_facts` 返回了代码、资源或事实时，在本地追加一行 JSONL，记录 UTC 时间（`time`）、工具名（`tool`）、本次生效级别（`access`）与服务级别（`server_access`）、按真实名称记下的披露条目（`items`：类、方法、资源路径、搜索内容或事实编号），以及返回字符数（`characters`）。该文件只留本地，从不对外发送。
