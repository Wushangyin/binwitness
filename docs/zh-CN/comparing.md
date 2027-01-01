# 对比与核对

[README](../../README.zh-CN.md) · [English](../comparing.md) · **简体中文**

## 对比两次扫描

```
binwitness compare first/ second/ -o comparison
```

用于复测：新一版交付对上一版的发现做了什么。两个参数都是 `binwitness.json` 或它所在的目录，任何 1.x 版本写的都可以；较旧的结果缺少 `compare` 要用到的一部分内容，旧交付还在手里时，建议用新版本重新扫描一遍。摘要打印在终端，加 `-o` 时全部内容写入 `comparison.json` 和 `comparison.csv`；仍然存在的和新增的发现，表格最后一列写明[怎么改](gate.md#每条发现怎么改)。这个命令不查询任何服务。发现按 CVE 和包对应，不看版本，每条给出一个状态和原因：

| 状态 | 含义 |
|---|---|
| `fixed` | 组件换成了不受影响的版本，或不再交付 |
| `remaining` | 仍然存在，版本没变，或新版本同样受影响 |
| `new` | 上一次没有：新出现的组件或版本、此后才发布的公告，或上一次没查到的 |
| `unconfirmed` | 没有出现，但新扫描说明不了原因：查询失败；或组件不见了，而它的文件（或装着它的 jar）还在，只是未识别或被算作自有的，有新出现的 jar 没能查询，依赖声明或脚本提到它却没写版本，同名的包现在来自代码仓库、文件夹或 Linux 发行版而不是包仓库，它的锁文件不在了、只剩打包后的脚本，有文件没读，或有脚本没查询，它的项目缺少构建产物或锁文件，或新扫描被要求排除更多内容 |
| `no-longer-reported` | 同一版本仍在交付：变的是公告，不是交付物。或者那个文件本身仍在交付，只是新扫描把它识别成了另一个组件（`identified-differently`） |

各状态的数目按「某个包里的某个漏洞」计：同一漏洞在两个包里算两条。某次扫描没有查全、数目因此可能偏大或偏小时，每一行都会写明，并写清是哪一次。

摘要列出 `unconfirmed` 和 `no-longer-reported` 的发现时，写的是旧扫描里有这个漏洞的版本。新交付里这个包是别的版本时，写在后面的括号里，如 `3.3.1 (delivered now: 3.6.0)`，这不表示括号里的版本有这个漏洞。

`not known` 一行列出包仓库和文件都说明不了名称或内容的东西，按类给出旧扫描和新扫描的数目：未识别的 jar、内容不清楚的打包脚本、哪个已发布的包里都没有的脚本、没有版本的脚本和依赖声明、没有元数据的 Python 包、没有随构建结果交付的源文件。`comparison.json` 的 `not_recognised` 是同样的内容。比以前多了就值得看一下：原来认得出的组件，现在可能成了其中之一。

两次扫描中影响结果的选项（`--exclude`、自有代码前缀、`--class-search` 等）也会对比，不一致时点名，因为它们会让发现出现或消失。

两次扫描都用 [`--product`](candidates.md#应用本身--product) 指定了的产品也会对比，与发现分开、不计入发现：摘要里一行，`comparison.json` 的 `products`，`comparison.csv` 里生态为 `product named by the user` 的行。只有一次扫描指定的不对比，并会写明。

只有其中一次[没扫到](scanning.md#不读取的依赖文件)的项目也会点名。项目按它在输入中的文件夹对应；文件夹或压缩包的名字只差版本号、日期或提交号时（先是 `shop-1.0/web`，后是 `shop-1.1/web`）算同一个，换了标签、来自另一个仓库或换了保存格式的镜像也算；挪了位置或改成别的名字则算另一个项目，已修复的发现可能因此落在 `unconfirmed`。

同一个包可能在一个项目里已是新版本，而原来用着有漏洞版本的那个项目这次没扫到。新版本说明不了那个项目的情况，所以这条发现是 `unconfirmed`；新扫描仍读得到原来带着有漏洞版本的那份东西（项目的锁文件、已安装的包，或那个 jar）时，才是 `fixed`。以下情况仍会是 `unconfirmed`：

- 下层项目原来的版本来自上层的锁文件，现在那里没有这些包了，或只有它不接受的版本，这个项目因此不再算覆盖到。1.8.0 之前的结果没有记录哪些项目是这样，下层任何一个新出现的未覆盖项目都算；
- 包从 Python 环境里消失了，而这个环境所属的项目不再算覆盖到；
- 原来的 jar 从一个放 jar 的文件夹里消失，或连同装着它的应用一起消失，而有 Java 项目没带构建产物，那个 jar 可能就是它的；
- 新位置上出现了没覆盖到（或锁文件读不出来）的项目，它要用这个包，或要用旧扫描里带来这个包的另一个包，而且要求的范围包含有漏洞的版本：它可能是从原来的项目里拆出来的。Java 则是只在新扫描里没覆盖到的任何一个项目，也不看它要求的版本；算覆盖到、但这个包不在 jar 之中（或没有它写明的那个版本）的项目也一样。这些项目要用哪些包，记在 [`not_covered_asks`](scanning.md#不读取的依赖文件) 里。旧扫描不清楚各个包要用什么时（`requirements_unknown`，或只有 `node_modules`、没有锁文件），同一文件、同一环境或同一 `node_modules` 里的任何一个包都可能带来它。旧扫描里没有的包会带来什么无从得知，所以只要用这类包的项目不会让发现变成 `unconfirmed`，但对比结果仍会点名这个项目；
- 新扫描读不了或没读全某个归档包（jar、war、zip、tar）、安装包、镜像或文件夹（记在 `not_read` 里）。任何东西都可能放了进去，所以在它能读出来之前，没有一条会是 `fixed`，除非已经从里面读到这个包的另一个版本。上次也读不了的不算；
- 只有新扫描读不了的锁文件或 requirements 文件，而它的项目又没有写明要什么：在它能读出来之前，同一生态的包没有一条会是 `fixed`；
- 自家的 jar 这次不再装着它的库，旁边也没有，而这个包是和那些库一起消失的；
- 某个项目要用这个包，或要用带来它的另一个包，要求的范围包含有漏洞的版本，它自己的锁文件或 `node_modules` 里却没有（[`missing_dependencies`](scanning.md#不读取的依赖文件)），而上次并不缺；
- requirements 文件写了这个包，或带来它的另一个包，却没写死版本，范围包含有漏洞的版本，而项目上次并没有这样要求它；
- requirements 文件不再写这个包，却新写了一个来自文件夹、代码仓库或归档包的包：它叫什么、会带来什么，要等 pip 构建时才知道（`not-from-the-registry`）。只供开发用的 requirements 文件不影响交付过的包；
- requirements 文件里仍有带来这个包的那个包，版本也没变，却不再写这个包本身；
- requirements 文件不再写这个包，或项目的锁文件、环境已经不在而只剩 requirements 文件，新扫描又没能向 PyPI 查到这类文件里的包会带来什么（`requirements_not_looked_up`）；
- 两次都没扫到的项目，这次要用这个包，或要用带来它的另一个包，要求的范围包含有漏洞的版本，而上次并没有这样要求它。

项目没带自己的锁文件、已安装的包或构建产物时，也可能因为上层的锁文件、`node_modules` 或 Python 环境（Java 则是任何一处 jar）恰好有它所要的全部而算覆盖到（`taken_for_covered`）。那一份不一定是给它的，所以它自己原来带着的包是 `unconfirmed`；只有工作区声明或锁文件本身写明了包含这个项目、环境里装着这个项目，或者 jar、war 用的是项目的名字，才不受此限。上层文件夹里连同文件一起消失的包也按 `unconfirmed` 处理；项目换了名字或位置的，则任何一处这样消失的包都是。Java 对任何消失的 jar 都这样处理，除非那个项目上次也是这样算覆盖到的。npm 或 Python 项目上次也是这样算覆盖到的，而上层的锁文件被同一文件夹里的另一份顶替（比如换了工具），原来那份锁文件里的包不受影响。

版本只能从 Python 环境里得知、同一项目的 requirements 只写了名字没写版本的包，环境这次没带来时，是 `unconfirmed`。

两次都没扫到的项目，也可能有一部分版本是写明的，比如 `pom.xml` 旁边放着几个 jar。这部分不见了、原处又没读到别的，其中的包同样是 `unconfirmed`。Python 项目即使原来写着某个包的 requirements 或锁文件仍读得到、只是不再写它，也是如此。

`node_modules` 里有什么，就算这个项目交付了什么。旧锁文件里列出的、只供开发用的包，如果新交付换成了不含开发依赖的 `node_modules`，就算已经没有了（`component-removed`）。

凭[残留的版本号](scanning.md#残留的版本号)认出的库，原来带着它的文件还在交付、却不再写着版本时，是 `unconfirmed`（`no-longer-stated`）：去掉的可能只是版本号，库还在。1.10.0 之前的扫描不查这类版本号，1.15.0 之前的不查[公开发布的 jar 里的脚本](scanning.md#随项目拷入的-javascript-文件)；与那时的结果对比，只凭这些查出的发现是 `new`，原因写 `not-looked-for-before`，不表示是后来才加进去的。

打包后的前端代码（`packed_scripts`）看不全里面有什么。原来带着某个 npm 包的锁文件或 `node_modules` 不在了，而新交付里有可能由它打包而成的代码时，这条发现是 `unconfirmed`（`only-in-packed-scripts`）。这样的代码指：旁边和上层都没有锁文件或 `node_modules` 的；或者离它最近的那一份在丢了锁文件的文件夹的上层，或是新出现的，又没有内容写明那一份是给那个项目的。项目顶层的锁文件换成了某个部分自己的（如 `server/package-lock.json`）时，如果另一个部分现在没有任何内容说明，而它的产物可能就放在这个部分里（比如前端打包到后端的 `public` 目录），那么这个部分里的打包代码也算。再没有东西说明这个项目有什么时（比如整个文件夹都不在了，或只剩源码），任何一个原来没有这种代码的项目里新出现的都算。单独放着的脚本也一样：它可能被合并进了新出现的打包代码，但自己有锁文件的另一个项目的打包代码不算。内容（按 SHA-256）与这个项目自己上次的打包产物相同的代码，不论现在放在哪里，都算带有这个包。与 Maven Central 上的发布一致的 jar，里面的脚本算那个库自己的，应用的 jar 或 war 里的不算。

锁文件还在、只是不再列出这个包或换了版本时，以锁文件为准。如果这个项目的打包代码和上次完全相同，对比结果会点名：要么它不是用这些包打包的，要么没有重新打包、里面还是旧版本。

`node_modules` 里的某个包只剩下脚本、没有了 `package.json` 时，也是 `unconfirmed`（`file-unidentified`）。

库还在交付、但换成了 binwitness 认不出的形式时（见[局限](limitations.md)），算已经没有了，它的发现因此是 `fixed`：类文件并入了别的 jar 而没带 `pom.properties`；脚本写进了网页，改成了 `.mjs`、`.cjs` 文件，或单独压缩成了 `.js.gz`；或者装进了单文件程序，或没被认出来的安装程序。

同一个项目内也同样谨慎。一个包原来出现在好几处，这次只在其中一处看到、且是不受影响的版本时，只要其他几处仍可能留着旧版本，这条发现就是 `unconfirmed`：有同名的 jar 或脚本没能识别，原来认得出带有这个包（不论哪个版本）的 jar 或脚本这次认不出内容，有依赖声明提到它却没写版本，或新扫描排除了、没读出原来带着它的文件。旁边有新版本，也抵消不了一个这次用 `--exclude` 排除或没读出来的文件。这是逐个文件夹判断的：另一个项目现在写明了版本，或不再有这样的 jar，都不能抵消。没读出来的东西只影响它可能装着的那类包，比如有 jar 没查询，不会让 npm 包变成 `unconfirmed`。没能查询的 jar 如果上一次交付里就有、内容完全相同，也不计入。重新构建过的算新出现的 jar，文件名相同也一样，因为无从得知里面合并了什么。自有 jar 每次交付都会重新构建时，请在两次扫描中都按文件名开头指明（`--first-party-jar shop-`）：这样它们不再查询，也就不计入这一项。`--first-party-group com.acme` 对写明了 Maven 坐标的 jar 有同样作用。

组件不见了、同一漏洞却还在另一个包里（比如换了坐标），旧包那一行会在 `same_vulnerability_in` 里列出它，摘要给出这类行的数目。

仍然存在的发现还会给出旧扫描时的等级（`old_severity`），等级变了时摘要里会写明。

两次扫描都查过 [NVD 候选](candidates.md)时，候选也会对比，与发现分开：摘要用一行写明新增、仍在和不再出现的数目，并列出新增候选中最严重的几条；`comparison.json` 的 `candidates` 列出全部新增的，`comparison.csv` 里是状态为 `new NVD candidate` 的行。是否新增按 CVE 和包判断，不看版本。NVD 的数据可能变过；两次扫描用的 binwitness 版本不同时，找候选的规则也可能变过。

要让构建在出现新问题时失败，见 [CI 门禁](gate.md)。

### 复测的步骤

1. 先把第一次交付的结果原样留一份：`cp -r out first`。再扫描到同一个目录会覆盖它。
2. 用同样的选项把新交付扫描到同一个目录：`binwitness scan second-delivery/ -o out`。第一次用了 `--keep-code` 的，这次也加上。`out/reviews.json` 里的[审阅记录](mcp.md#审阅记录)会保留。
3. 对比：`binwitness compare first out -o comparison`。
4. 有审阅记录时，`binwitness reviews out -o comparison --root second-delivery/` 会写明每条所引的内容[现在是否还一样](mcp.md#重新扫描之后)。标为 `changed` 的需要重新审阅，`review_queue` 会把它们排在最前面。
5. `unconfirmed` 逐条人工确认。它既不是已修复，也不是仍然存在，而是不知道；原因一栏说明了该向对方要什么：构建产物、锁文件，或一份能读的文件。

## 核对其他扫描工具的结果

```
binwitness crosscheck out/binwitness.json other-tool.csv -o crosscheck.json
```

对另一个工具报告、而 binwitness 没有复现的每条发现，`crosscheck` 到 GitHub 已审核的漏洞库里查原始公告，再为分歧归类。按产品名（CPE）匹配的工具会把一条公告挂到同一产品的所有模块上，这个命令能看出一份报告里有多少是这类噪声。

另一个工具的结果可以是带 `vulnerabilities` 部分的 CycloneDX JSON，也可以是包含 `component,version,vulnerability` 三列的 CSV。CSV 中的 `component` 写成 `group:artifact`、`npm:name`、`pypi:name` 或 purl。vulnerability 留空表示该工具识别出了这个组件，但没有发现漏洞。

只比较两个工具都识别出、且版本相同的组件，识别上的差异单独列出。CVE 和 GHSA 编号及别名按大小写无关的方式配对，报告保留原写法。CycloneDX 组件的 `purl` 为 null 时会警告并跳过该组件。

同一文件的任一发布坐标命中受影响区间，即可确认该发现。binwitness 没有复现的每条发现归入以下一类：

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

GitHub 按 CVE 搜索只能找到带有该 CVE 编号的公告，而项目自己发的公告有时只把它列为相关（netty 针对 HTTP/2 Rapid Reset 的公告，CVE-2023-44487）。所以对 GitHub 没有归到该组件名下的 Maven 发现，binwitness 还会读取该组件 groupId 下每个模块的 OSV 公告：有一条影响当前版本并引用了该 CVE 的，判 `confirmed`；引用它的是兄弟模块的，判 `same-project-other-module`。[不确定是否公开的](network.md#不确定是否公开的-maven-名称) groupId 不发送，报告的 `groups_not_asked` 列出它们。

扫描结果带有[候选](candidates.md)时，另一个工具的发现如果同时是本次扫描在同一组件上的候选，会在 `candidate_cpe` 中注明该 CPE，摘要按类别给出数量。这类发现通常属于 `unattributed` 和 `no-github-record`。

使用 GitHub 令牌可以把 API 限额从每小时 60 次提高到 5,000 次。binwitness 依次从 `GITHUB_TOKEN`、`GH_TOKEN` 或 `gh auth token` 读取令牌。
