# CI 门禁

[README](../../README.zh-CN.md) · [English](../gate.md) · **简体中文**

`binwitness scan` 和 `binwitness compare` 都能用退出状态码让构建失败。`scan` 之后，查到的全部计入；`compare` 之后，只计入新交付带来的或变严重的，已有旧问题的项目可以直接用起来。

| 选项 | 作用 |
|---|---|
| `--fail-on high` | 计入该等级及以上的发现（`critical`、`high`、`medium`、`low`） |
| `--fail-on-kev` | 计入已知被利用（CISA KEV）的发现，不看等级；可以单独用，也可以和 `--fail-on` 一起用 |
| `--fail-on-ignore-dev` | 只有开发依赖才有的发现不计入 |
| `--accepted 文件` | 文件里[已接受的风险](#已接受的风险)不计入 |

## 退出状态码

| 状态码 | 含义 |
|---|---|
| 0 | 没有要计入的，且识别出来的内容都查过 |
| 2 | 命令或已接受风险的文件写得不对 |
| 3 | 有要计入的 |
| 4 | 没有确定要计入的，但有些情况无法确定 |

既有要计入的、又有无法确定的，状态码是 3，两样都会写出来。错误输出的最后几行逐条写明：哪条发现、在哪个组件里、为什么计入、是哪个选项计入的，以及怎么改：

```
binwitness: --fail-on: 36 findings fail the gate, listed once for each component that has them, 38 in all:
binwitness:   critical CVE-2015-3253 pkg:maven/org.codehaus.groovy/groovy-all@2.3.5: new (new component) [--fail-on critical]; what to do: upgrade org.codehaus.groovy:groovy-all 2.3.5 to 2.4.21, which clears it (step 12 of upgrades.csv of the new scan)
```

一条发现落在几个组件里就占几行，同一个包的两个版本算两个组件。行数因此比发现多时，开头那行两个数都写，上面就是 36 条发现、共 38 行；一样多时只写 `36 findings fail the gate:`。

日志里只列前 20 行，全部的在 `gate.json` 里，日志会写出它的路径。写了 `gate.json` 时，会超过 300 个字符的行不写理由，末尾注明 `in full in gate.json`。改哪个、改到哪个版本总是写全，所以名称很长时，这样的行仍可能超过 300 个字符。`compare` 之后，`comparison.csv` 的最后一列 `what to do` 也有。

### 每条发现怎么改

取自[升级计划](upgrades.md#按顺序列出upgradescsv)，不会直接照搬公告里的修复版本：那个版本可能没有发布，也可能带来更严重的问题。`gate.json` 里的 `code` 有以下几种：

| code | |
|---|---|
| `cleared-by-the-upgrade` | 升到这一步的目标版本，这条发现就消除了 |
| `stays-after-the-upgrade` | 这一步有目标版本，但这条发现仍在，并写明原因：没写修复版本，或有修复的版本总体更差 |
| `change-the-host` | 组件在一个已发布的构件里面，要升级的是那个构件；升级之后里面是什么，要重新扫描新的构件才知道 |
| `no-version-to-upgrade-to` | 没有更好的已发布版本：替换或移除 |
| `remove-malicious` | 移除 |
| `named-for-another-coordinate` | 这条发现只写在同一文件的另一个坐标名下 |
| `not-verified`、`not-looked-for` | 没能核对版本，或用了 `--no-upgrades` |

以下情况状态码是 4：

- 有查询失败，有文件或锁文件读不出来，或没有找到任何可查的内容；
- 有包因为[名称不一定公开而没有查询](network.md#来自自有包仓库的包)；
- 用了 `--fail-on-kev`，而 KEV 目录取不到；
- 某条发现不见了，新扫描说明不了原因（`unconfirmed`），而它本来是要计入的；或者用了 `--fail-on-kev`，而旧扫描当时取不到 KEV 目录，不知道它要不要计入；
- 新扫描被要求比旧扫描少查：多了 `--exclude` 或自有代码前缀，加了 `--no-js`，或不再用 `--class-search`。

没有找到可查的内容，指的是一个 jar、一个组件都没有；只要有一个，状态码就可能是 0。所以认出得很少时，0 不代表这次交付查过了。哪些没查，看日志里 `nothing ... was found in what was identified; that leaves out ...` 那一行，或 `gate.json` 的 `not_looked_at`。公开名单里没有、因此[没有发送的 Maven 名称](network.md#不确定是否公开的-maven-名称)也写在那里，不会使状态码变成 4。

### `compare` 之后计入哪些

| 发现 | 是否计入 |
|---|---|
| `new`，或出现在旧版本之外新增的版本里 | 计入 |
| `remaining`，比旧扫描时严重 | 现在达到该等级就计入 |
| `remaining`，旧扫描之后才已知被利用 | 用了 `--fail-on-kev` 时计入 |
| `remaining`，不再只是开发依赖才有 | 用了 `--fail-on-ignore-dev` 时计入（上次因此没有计入） |
| `remaining`，对它的接受[不再有效](#已接受的风险) | 计入 |
| `remaining`，恶意包 | 计入 |
| 其他 `remaining` | 不计入，用一行写明有几条 |
| `fixed` | 不计入 |
| `no-longer-reported` | 不计入，用一行写明有几条，因为交付并没有修它 |
| `unconfirmed` | 状态码 4 |

旧扫描没有查全时，会用一行说明：算作新增的，也可能原来就有。两次扫描各有多少认不出的内容（jar、打包脚本、找不到对应包的脚本、没有版本的名称），由 [`compare` 的摘要](comparing.md#对比两次扫描)按类列出旧、新两个数；变多了不影响状态码。

### 不计入的

- 公告没有给出严重等级的发现（`UNKNOWN`）只在 `--fail-on low` 时计入，其余时候用一行点名。
- 没到该等级、但已知被利用的发现，没用 `--fail-on-kev` 时用一行点名。
- 恶意包不论在哪都计入，因为它在安装时就会运行。
- [NVD 候选](candidates.md)和[用 `--product` 指定的产品](candidates.md#应用本身--product)的记录从不计入，用一行写明有几条，`gate.json` 里有清单。
- 找到了、却因为没有名称或版本而没法查的内容会点名，不改变状态码，见[扫描](scanning.md#--fail-on-的退出状态码)。

## 已接受的风险

一个文本文件，每个组件版本里的每个漏洞写一条。两条之间空一行，`#` 开头的行是注释：

```
# 商城系统已接受的风险

vulnerability: CVE-2020-36518
component: pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.4
accepted-by: 安全组
reason: 该服务只读取自家后端发来的 JSON。
until: 2027-03-31

vulnerability: CVE-2021-44228
component: pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
accepted-by: 安全组
reason: 所有服务器都已关闭消息查找功能，计划二月升级。
until: 2027-02-28
known-exploited: yes
```

| 字段 | |
|---|---|
| `vulnerability` | 结果里显示的编号。也可以写同一条发现的其他编号（如 GHSA），前提是它只对应一条发现 |
| `component` | 带准确版本的 purl，照 `binwitness.json` 或门禁输出里的写。不接受版本范围 |
| `accepted-by`、`reason` | 谁接受的，为什么 |
| `until` | 有效的最后一天，按 UTC 计 |
| `known-exploited` | 明知已被利用仍然接受时写 `yes`；可以不写 |

缺字段、字段为空、字段名不认识或格式不对时，命令在扫描开始之前就以状态码 2 退出，并点名每一处。两条记录对同一条发现写得不一致时也一样。

以下情况一条记录不再有效，那条发现重新计入：

- 过了最后一天；
- 组件换了版本，仍受影响；
- 漏洞已知被利用，而记录里没有写 `known-exploited: yes`。KEV 目录取不到时无从得知，状态码是 4；
- 写的编号在这个组件里对应不止一条发现。请按 CVE 各写一条。

已接受的发现仍留在所有结果里。门禁会列出它们、由谁接受、到哪天为止，`vulnerabilities.csv` 或 `comparison.csv` 的 `accepted` 一列也有；没有对应到任何发现的记录会点名。

**这个文件要取自构建流程自己的来源，不要取自被扫描的内容。** 交付物如果自带一份已接受风险的清单，就等于自己放行自己的问题。流水线构建的是合并请求时，请从受保护的分支上取。

## `gate.json`

和结果写在一起：`scan` 总会写，`compare` 用了 `-o` 才写。只有用了门禁选项才有这个文件；在同一目录里开始新的扫描或对比时，旧的会删掉。

| 字段 | |
|---|---|
| `exit_status` | 0、3 或 4 |
| `switches`、`day` | 用了哪些选项，`until` 是跟哪一天比的 |
| `counted` | 计入的每条发现和组件，是哪些选项计入的（`switches`），为什么（`because`：`code` 和一句说明），[怎么改](#每条发现怎么改)（`what_to_do`：每个组件一项，有 `code`、步骤号 `step`、目标版本 `target`、在某个构件里面时的 `host`，以及一句说明） |
| `cannot_tell` | 无法确定的：`code`、一句说明；针对具体发现时另有 `findings`；查询失败时另有 `listed_in`，写明没查的内容列在 `binwitness.json` 的哪些字段 |
| `gaps` | 结果没有回答的全部内容，不论影不影响状态码：[类别](output.md#不知道的分四类) `kind`（`stops-a-gate`、`incomplete`、`not-known`、`out-of-scope`）、`name`、数目 `count`、带一个例子的说明，以及 `binwitness.json` 里列出它们的字段 `field` |
| `not_counted` | `accepted`、`remaining`、`for_development`、`without_a_severity`、`known_exploited_without_the_switch`、`no_longer_reported`、`product_records`、`candidates` |
| `not_looked_at` | 状态码没有涵盖的内容 |
| `old_scan_not_whole` | 旧扫描没能查的内容 |
| `acceptances` | 文件里的每条记录：有效（`holds`）、无效（`void`）或没用上（`unused`），原因，以及它指的发现 |

## 例子

每次交付都扫描，跟上一次发布的结果对比；发布之后，把这次的结果留作下次的对照：

```
binwitness scan delivery/ -o new
binwitness compare released/ new/ -o comparison --fail-on high --fail-on-kev --accepted accepted-risks.txt
```

第一条命令不带门禁，旧问题就不会让构建失败；它没能查到的内容，会让第二条命令以 4 退出。上次发布的结果只需要留 `binwitness.json`。

那次扫描之后才公布的公告也算[新增（`new`）](comparing.md#对比两次扫描)，会让构建失败，哪怕交付物没有变。只想比较两份交付物的，在同一次任务里把上次发布的也重新扫描一遍，跟这次的结果对比；这需要留着上次发布的文件，只留 `binwitness.json` 不够。

下面是 GitHub Actions 的写法，上次发布的结果和已接受风险的文件都放在受保护的分支上：

```yaml
jobs:
  dependencies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {path: source}
      - uses: actions/checkout@v4
        with: {ref: main, path: trusted}
      - uses: actions/setup-python@v5
        with: {python-version: "3.13"}
      - run: pip install binwitness
      # 以前各次运行时服务给出的回答。缓存不会被覆盖，所以每次运行用自己的 key
      - uses: actions/cache/restore@v4
        with:
          path: ~/.cache/binwitness
          key: binwitness-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: binwitness-
      # 在这里构建到 source/dist：版本在 jar 和锁文件里
      - run: binwitness scan source/dist -o new
      # 在这里保存，不留到最后：被门禁拦下的任务不会保存缓存
      - uses: actions/cache/save@v4
        if: always()
        with:
          path: ~/.cache/binwitness
          key: binwitness-${{ github.run_id }}-${{ github.run_attempt }}
      - run: >
          binwitness compare trusted/security/released new -o comparison
          --fail-on high --fail-on-kev --accepted trusted/security/accepted-risks.txt
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: dependencies
          path: |
            new
            comparison
```

第一次运行没有缓存，要几分钟，时间几乎都花在等待服务回答上；以后各次只查新增的，以及[超过 `--max-age`](scanning.md#选项)的。以下用 1.18.0 实测：16 核，家用网络，未安装本地数据集。

| 交付物 | | 第一次 | 第二次 |
|---|---|---|---|
| `jspwiki-war-2.11.1.war` | 33 MB，75 个 jar，62 个漏洞 | 141 秒 | 8 秒 |
| `jeesite.zip`（源码，含脚本） | 33 MB，9 个 jar，763 个脚本，37 个漏洞 | 290 秒 | 2 秒 |
| `activiti-app-6.0.0.war` | 50 MB，116 个 jar，213 个脚本，215 个漏洞 | 384 秒 | 17 秒 |

耗时主要取决于有多少不同的 jar、脚本和漏洞，而不是文件大小。任务设了 `timeout-minutes` 的，先用自己的交付物跑一次再定，并给回答较慢的服务留出余地：上面最慢的一次，20 分钟约是它的三倍。中途被终止的扫描不写结果，但服务已经给出的回答都在缓存里。
