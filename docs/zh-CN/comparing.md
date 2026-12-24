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
| `unconfirmed` | 没有出现，但新扫描说明不了原因：查询失败；或组件不见了，而它的文件（或装着它的 jar）还在、只是未识别，依赖声明或脚本提到它却没写版本，有文件没读或没查询，有项目缺少构建产物或锁文件、而上一次没有点名它，或新扫描被要求排除更多内容 |
| `no-longer-reported` | 同一版本仍在交付：变的是公告，不是交付物 |

两次扫描中影响结果的选项（`--exclude`、自有代码前缀、`--class-search` 等）也会对比，不一致时点名，因为它们会让发现出现或消失。

只有其中一次[没扫到](scanning.md#不读取的依赖文件)的项目也会点名。项目按它在输入中的文件夹对应；文件夹或压缩包的名字只差版本号、日期或提交号时（先是 `shop-1.0/web`，后是 `shop-1.1/web`）算同一个，挪了位置或改成别的名字则算另一个项目，已修复的发现可能因此落在 `unconfirmed`。

同一个包可能在一个项目里已是新版本，而原来用着有漏洞版本的那个项目这次没扫到。新版本说明不了那个项目的情况，所以这条发现是 `unconfirmed`；新扫描仍读得到原来带着有漏洞版本的那份东西（项目的锁文件、已安装的包，或那个 jar）时，才是 `fixed`。有两种情况仍会是 `unconfirmed`：上层项目的锁文件里已没有这个包，但它下面有项目没带锁文件；原来的 jar 不在了，而有 Java 项目没带构建产物，那个 jar 可能就是它的。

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
