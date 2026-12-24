# 对比与核对

[README](../../README.zh-CN.md) · [English](../comparing.md) · **简体中文**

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
| `unconfirmed` | 没有出现，但新扫描说明不了原因：查询失败；或组件不见了，而它的文件（或装着它的 jar）还在、只是未识别，依赖声明或脚本提到它却没写版本，同名的包现在来自代码仓库或 Linux 发行版而不是包仓库，它的锁文件不在了、只剩打包后的脚本，有文件没读或没查询，它的项目缺少构建产物或锁文件，或新扫描被要求排除更多内容 |
| `no-longer-reported` | 同一版本仍在交付：变的是公告，不是交付物。或者那个文件本身仍在交付，只是新扫描把它识别成了另一个组件（`identified-differently`） |

两次扫描中影响结果的选项（`--exclude`、自有代码前缀、`--class-search` 等）也会对比，不一致时点名，因为它们会让发现出现或消失。

只有其中一次[没扫到](scanning.md#不读取的依赖文件)的项目也会点名。项目按它在输入中的文件夹对应；文件夹或压缩包的名字只差版本号、日期或提交号时（先是 `shop-1.0/web`，后是 `shop-1.1/web`）算同一个，挪了位置或改成别的名字则算另一个项目，已修复的发现可能因此落在 `unconfirmed`。

同一个包可能在一个项目里已是新版本，而原来用着有漏洞版本的那个项目这次没扫到。新版本说明不了那个项目的情况，所以这条发现是 `unconfirmed`；新扫描仍读得到原来带着有漏洞版本的那份东西（项目的锁文件、已安装的包，或那个 jar）时，才是 `fixed`。以下情况仍会是 `unconfirmed`：

- 下层项目原来的版本来自上层的锁文件，现在那里没有这些包了，或只有它不接受的版本，这个项目因此不再算覆盖到。1.8.0 之前的结果没有记录哪些项目是这样，下层任何一个新出现的未覆盖项目都算；
- 包从 Python 环境里消失了，而这个环境所属的项目不再算覆盖到；
- 原来的 jar 不在了，而有 Java 项目没带构建产物，那个 jar 可能就是它的。

项目没带自己的锁文件和已安装的包时，也可能因为上层的锁文件或 Python 环境恰好有它所要的全部而算覆盖到（`taken_for_covered`）。那一个不一定是给它的，所以它自己的锁文件或环境里原来的包是 `unconfirmed`；只有工作区声明或锁文件本身写明了包含这个项目，或者环境里装着这个项目，才不受此限。

两次都没扫到的项目，也可能有一部分版本是写明的，比如 `pom.xml` 旁边放着几个 jar。这部分不见了、原处又没读到别的，其中的包同样是 `unconfirmed`。Python 项目即使原来写着某个包的 requirements 或锁文件仍读得到、只是不再写它，也是如此。

打包后的前端代码（`bundled_scripts`）看不出里面有什么。原来带着某个 npm 包的锁文件或 `node_modules` 不在了，而新交付里有这样的代码、又没有对应的锁文件或 `node_modules` 时，这条发现是 `unconfirmed`（`only-in-packed-scripts`）。上层文件夹里有锁文件或 `node_modules` 的，只有当这些代码既不在丢了锁文件的那个文件夹里、也不在新出现的文件夹里，或者有内容写明它是给那个项目的时，才算有对应。

同一个项目内也同样谨慎。一个包原来出现在好几处，这次只在其中一处看到、且是不受影响的版本时，只要其他几处仍可能留着旧版本，这条发现就是 `unconfirmed`：有同名的 jar 或脚本没能识别，有依赖声明提到它却没写版本，或新扫描排除了、没读出原来带着它的文件。旁边有新版本，也抵消不了一个这次用 `--exclude` 排除或没读出来的文件。这是逐个文件夹判断的：另一个项目现在写明了版本，或不再有这样的 jar，都不能抵消。没读出来的东西只影响它可能装着的那类包，比如有 jar 没查询，不会让 npm 包变成 `unconfirmed`。

组件不见了、同一漏洞却还在另一个包里（比如换了坐标），旧包那一行会在 `same_vulnerability_in` 里列出它，摘要给出这类行的数目。[NVD 候选](candidates.md)不参与对比。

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

GitHub 按 CVE 搜索只能找到带有该 CVE 编号的公告，而项目自己发的公告有时只把它列为相关（netty 针对 HTTP/2 Rapid Reset 的公告，CVE-2023-44487）。所以对 GitHub 没有归到该组件名下的 Maven 发现，binwitness 还会读取该组件 groupId 下每个模块的 OSV 公告：有一条影响当前版本并引用了该 CVE 的，判 `confirmed`；引用它的是兄弟模块的，判 `same-project-other-module`。

扫描结果带有[候选](candidates.md)时，另一个工具的发现如果同时是本次扫描在同一组件上的候选，会在 `candidate_cpe` 中注明该 CPE，摘要按类别给出数量。这类发现通常属于 `unattributed` 和 `no-github-record`。

使用 GitHub 令牌可以把 API 限额从每小时 60 次提高到 5,000 次。binwitness 依次从 `GITHUB_TOKEN`、`GH_TOKEN` 或 `gh auth token` 读取令牌。
