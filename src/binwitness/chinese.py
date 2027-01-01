"""The report in Chinese: every sentence that :mod:`binwitness.report` can have in it, by its English, and those of a scan by their code.
The words are those of the manual (docs/zh-CN).

Whoever adds a sentence adds it here as well: one that is missing is an error where the page is made, and a test finds it before that. What is
in braces is put in; an element, as a file name in its own type, comes in the same order as in English. A number stands with digits here
where it does in English, and nowhere else. The space between Chinese and other letters is made by :mod:`binwitness.wording`."""
from __future__ import annotations

from .wording import Language, Template

TEXTS: dict[str | tuple[str, str], Template] = {
    # What stands between the parts of a list.
    ", ": "、",
    "; ": "；",
    " or ": "或",
    " and ": "以及",
    " ": " ",
    "": "",
    " → ": " → ",
    # Those of a scan that are not known by a code: a result of an earlier version, or of a later one.
    "in the words of the scan: {text}": "扫描记录原文：{text}",
    "{text} (in the words of the scan: {original})": "{text}（扫描记录原文：{original}）",
    "{text}.": "{text}。",
    # coverage.py
    "{number} of {components}": "{components}中的 {number} 个",
    "not looked up for {of_components}": "{of_components}未查询",
    "{command} installs data that this scan did not have": "运行 {command} 可安装本次扫描缺少的数据",
    "what {n} jars depend on": "{n} 个 jar 的依赖",
    "{what}: {names}": "{what}：{names}",
    "not checked for {number} of {components}": "{components}中有 {number} 个没有核对",
    "not known for {of_components}": "{of_components}无法给出升级建议",
    "{packages} not asked about: not on the public list of {as_of}, so not sent": "{packages}未查询：不在 {as_of} 的公开名单中，因此没有发送",
    "one that was published later is not on it either, and is looked up after binwitness db sync maven-hashes osv-maven":
        "在此之后发布的也不在名单中，运行 binwitness db sync maven-hashes osv-maven 之后会查询",
    "{packages} asked about by name alone: no public list has the version, or the kind of file, so it was not sent":
        "{packages}只按名称查询：公开名单中没有相应的版本或文件类型，因此没有发送这一信息",
    "{lookup}: {n}": "{lookup}：{n}",
    "{ecosystem} project files found, whose components are not in this result: {names}": "发现 {ecosystem} 项目文件，其中的组件不在本结果内：{names}",
    "what {n} {ecosystem} project files ask for": "{n} 个 {ecosystem} 项目文件所要求的包",
    "{packages} without metadata": "没有元数据的{packages}",
    "the libraries of {n} Java source files whose own classes were not found": "{n} 个 Java 源文件所用的库（扫描到的类中没有这些源文件自己的类）",
    "the packages of {n} front-end source files without a package.json or a lock file": "{n} 个前端源文件所用的包（没有 package.json 和锁文件）",
    "{what}, which import {names}": "{what}，这些文件导入了 {names}",
    "{text} ({follows})": "{text}（{follows}）",
    "{packages} asked for and not found": "项目需要而没有找到的{packages}",
    "{scripts} whose contents are not known": "内容不清楚的{scripts}",
    "{jars} that could not be identified": "未能识别的{jars}",
    "the packages of the operating system in {images}": "{images}中操作系统的软件包",
    "vulnerabilities not looked up (--no-vulns)": "漏洞未查询（--no-vulns）",
    "INCOMPLETE, and a gate exits with 4 instead of 0": "不完整，门禁会以 4 而不是 0 退出",
    "INCOMPLETE, with no effect on a gate": "不完整，对门禁没有影响",
    "NOT KNOWN": "不清楚",
    "OUT OF SCOPE": "不在范围内",
    "{n} jars not looked up": "{n} 个 jar 未查询",
    "{n} scripts not looked up": "{n} 个脚本未查询",
    "The files in {n:,} of these places tell the version of a component, which is in section 4.": "其中 {n:,} 处的文件中检测到了组件的版本信息，相关组件列在第 4 节。",
    "Of {n:,} jars or merged libraries, what a parent POM declares is not known.": "有 {n:,} 个 jar 或被合并的库，父 POM 声明的依赖不清楚。",
    "One can be in both numbers.": "同一个可能同时计入这两个数。",
    "Those above whose dependencies could not be read are among these.": "上文“依赖没有读取”的 jar 也计在这里。",
    "A library merged into a jar counts as a jar.": "合并在 jar 中的库也按一个 jar 计。",
    "{n} file(s) not read": "{n} 个文件没有读取",
    "{n} lock file(s) not read": "{n} 个锁文件没有读取",
    "{n} jars not compared with the published artifact": "{n} 个 jar 没有与已发布的构件比对",
    "vulnerabilities not checked for {n} components": "{n} 个组件没有核对漏洞",
    "{n} packages not looked up: they are from hosts that are not known as public registries, or from files beside the project, and their names are on no "
    "public list, so they were not sent (--public-npm or --public-pypi NAME: it is public; --public-mirror HOST: it has public packages only; "
    "--first-party-npm or --first-party-pypi PREFIX: they are your own)":
        "{n} 个包未查询：它们来自不能确定为公共包仓库的主机，或来自项目旁的文件，名称也不在任何公开名单中，因此没有发送（--public-npm 或 --public-pypi "
        "NAME：该名称是公开的；--public-mirror HOST：该主机只有公开的包；--first-party-npm 或 --first-party-pypi PREFIX：属于自有的包）",
    "licenses not looked up for {n} components": "{n} 个组件没有查询许可证",
    "CISA KEV catalog unavailable": "CISA KEV 目录无法取得",
    "upgrade targets not checked for {n} components": "{n} 个组件没有核对升级目标",
    "upgrade advisories not read for {n} components marked for removal": "{n} 个标为应移除的组件没有读取升级所需的公告",
    "dependencies not read for {n} jars": "{n} 个 jar 的依赖没有读取",
    "what {n} package(s) of the requirements files bring in not looked up": "requirements 文件中 {n} 个包所带入的包没有查询",
    "{scripts} that no published package was found to have": "没有找到所属已发布包的{scripts}",
    "{scripts} in published jars that no npm package was found to have, taken for the jars' own":
        "已发布 jar 中没有找到所属 npm 包的{scripts}，视为 jar 自有",
    "{scripts} packed from several libraries, not all of them known": "由多个库打包而成、其中的库没有全部识别的{scripts}",
    # nvd.py
    "{what} ({told})": "{what}（{told}）",
    "all versions": "所有版本",
    # output.py
    "not asked: no public list has the name or the version": "未查询：公开名单中没有该名称或该版本",
    "not looked up": "未查询",
    "looked up, none found": "已查询，未找到",
    "not known": "不清楚",
    "{name} (left behind: last release {version})": "{name}（没有随发布族更新：最后发布的版本是 {version}）",
    "the advisories name as fixed: {versions}": "公告写明的修复版本：{versions}",
    "{what}: {outcome}": "{what}：{outcome}",
    "{component} to {version}: {outcome}": "{component} 升到 {version}：{outcome}",
    "{n} more": "另有 {n} 条途径",
    "{n} remain: {ids}": "还剩 {n} 条：{ids}",
    "{n} brought in: {ids}": "新带来 {n} 条：{ids}",
    "alone it would need {version}": "单独升级则需要 {version}",
    "the project itself": "项目自身",
    "advice for the host itself: {advice}": "对宿主构件本身的建议：{advice}",
    "{id} comes from the advisory of {name} (fixed: {versions})": "{id} 来自 {name} 的公告（修复版本：{versions}）",
    "{id} comes from the advisory of {name} (fixed: none listed)": "{id} 来自 {name} 的公告（修复版本：没有列出）",
    # plan.py
    "{verdict} {target}": "{verdict}：{target}",
    "{what} with its family": "{what}（随发布族一起）",
    "{first} to {last}": "{first} 到 {last}",
    "the worst left is {severity}": "剩余的最高等级为{severity}",
    "{what} in {host} and {n} more": "{host} 及另外 {n} 处中的 {what}",
    "{step} to {target}": "{step}至 {target}",
    "a version later than {version}": "晚于 {version} 的版本",
    "{what} ({n} remain)": "{what}（还剩 {n} 条）",
    "{what} (left behind by {family})": "{what}（没有随发布族 {family} 更新）",
    "{what} (alone: {own})": "{what}（单独处理：{own}）",
    "calendar versions": "日历式版本",
    "{lines}, {n} major versions later": "{lines}，晚 {n} 个主版本",
    "only if step {step} goes to {targets}": "仅当第 {step} 步升至 {targets} 时才需要",
    "the severity of what is left is not known": "剩余发现的等级未知",
    "the worst left is {severity}, and the severity of {n} is not known": "剩余的最高等级为{severity}，另有 {n} 条等级未知",
    "this product": "该产品",
    "this component": "该组件",
    "these {n} artifacts": ("该构件", "这 {n} 个构件"),
    "{what} in {host}": "{host} 中的 {what}",
    "change the host {host}: {inside} inside": "更换宿主构件 {host}：内含 {inside}",
    "{step} ({crossed})": "{step}（{crossed}）",
    "its version range could not be read": "其版本范围无法读取",
    "{family} ({n} artifacts)": "{family}（{n} 个构件）",
    "On the same line": "在同一版本线内",
    "As one family": "作为一个发布族",
    "all {all} artifacts, with the {behind} that would be left behind": "全部 {all} 个构件，包括没有随之更新的 {behind} 个",
    "change the host {host}: {inside} and {n} more inside": "更换宿主构件 {host}：内含 {inside} 及另外 {n} 个",
    "clears {n}": "解决 {n} 条",
    "brings in {n}": "新带来 {n} 条",
    "{n} remain": "还剩 {n} 条",
    "known exploited": "已知被利用",
    "{n} with a potential path": "{n} 条有潜在路径",
    "nothing says that the target has the fix": "没有依据说明目标版本含有修复",
    "fixed in {versions}, and no version that could be taken leaves out more in all": "在 {versions} 中修复，但可选版本中没有哪个总体上能避开更多公告",
    "{n} remain ({ids})": "还剩 {n} 条（{ids}）",
    "{n} brought in ({ids})": "新带来 {n} 条（{ids}）",
    "nothing remains": "没有剩余",
    "{target} for {whom}: {outcome}; compatibility not assessed": "{target}，适用于{whom}：{outcome}；兼容性未评估",
    "the fixed version named, {versions}, is not in the local hash index, which does not tell whether it was published":
        "公告写明的修复版本 {versions} 不在本地哈希索引中，而该索引不能说明它是否发布过",
    "the worst severity left is not known": "剩余的最高等级不清楚",
    "the fixed version named, {versions}, was not published": "公告写明的修复版本 {versions} 没有发布过",
    "no fixed version is named": "公告没有写明修复版本",
    "no version of {name}, which is inside as well, could be checked": "同样在其中的 {name} 没有一个版本能够核对",
    "a later version on the same line is outside every version range that NVD has of this product":
        "同一版本线上有更晚的版本不在 NVD 为该产品写明的任何版本范围内",
    "only a version on a later line is outside more of the version ranges that NVD has of this product":
        "只有更高版本线上的版本能避开 NVD 为该产品写明的更多版本范围",
    "the best version that NVD's ranges tell of on this line is still inside some of them, and no later line does better":
        "就 NVD 的范围所能说明的，这条版本线上最好的版本仍在其中一些范围内，更高的版本线也不比它好",
    "NVD's version ranges name no later version that fewer of them cover: ask who publishes the product":
        "NVD 的版本范围没有提到哪个更晚的版本落在更少的范围内：请询问该产品的厂商",
    "upgrade {what}": "升级 {what}",
    "remove {what}": "移除 {what}",
    "replace or remove {what}": "替换或移除 {what}",
    "ask the publisher {what}": "向厂商询问 {what}",
    "the other artifacts of its release family go on without it: see whether what it does went into another of them, and replace or remove it":
        "同一发布族的其他构件继续发布，而它没有：请查看它的功能是否并入了其他构件，并将它替换或移除",
    "read from NVD's version ranges alone: whether such a version was published, and for this edition of the product, was not checked":
        "只依据 NVD 的版本范围得出：这样的版本是否发布过、对本产品的这个版次是否发布过，没有核对",
    "{n} of the records name this very version and no range: a patch that leaves the version number as it is may have the fix, which NVD does not say":
        "其中 {n} 条记录只写了这个版本本身，没有写范围：不改变版本号的补丁可能已含有修复，NVD 对此没有说明",
    "NVD names the last version that is affected and none that has the fix: take the first release after it that there is":
        "NVD 写明了最后一个受影响的版本，没有写明哪个版本含有修复：请取其后实际发布的第一个版本",
    "no fixed version is named for these coordinates, but one for others ({others}); whether that can take the place of this one was not checked":
        "公告没有为这个坐标写明修复版本，但为其他坐标写明了（{others}）；其他坐标能否代替它，没有核对",
    # products.py
    "no NVD product is known for it, so its vulnerabilities as a product were not checked": "不清楚它对应 NVD 的哪个产品，因此没有按产品核对它的漏洞",
    "its vulnerabilities as a product were not checked (NVD's records were not looked at in this scan)":
        "没有按产品核对它的漏洞（本次扫描没有查看 NVD 的记录）",
    "the name of its package is on no public list, so it was not sent to ask for advisories": "公开名单中没有其包名，因此没有发送名称去查询公告",
    "the advisories of its package could not be looked up": "其包的公告没有查成",
    "the advisories of its package were checked, {n} apply to this version": "已核对其包的公告，有 {n} 条影响这个版本",
    "the advisories of its package were checked, none applies to this version": "已核对其包的公告，没有影响这个版本的",
    "{text} (those of {name}, of the same project, were, as {products})": "{text}（同一项目的 {name} 已按产品 {products} 核对）",
    "none of the components is known to be the application itself; NVD's records about a product were looked up only for the {number} that components are "
    "linked with":
        "不能确定哪个组件就是应用本身；NVD 中关于产品的记录，只查询了与组件相关联的 {number} 个产品",
    "none of the components is known to be the application itself; its vulnerabilities as a product were not checked":
        "不能确定哪个组件就是应用本身；没有按产品核对它的漏洞",
    "NVD's range states no first version, so whether the flaw was in this version already is not said":
        "NVD 的范围没有写明起始版本，因此没有说明这个版本是否已有该缺陷",
    "vulnerable only when it runs together with another product, or on a platform, that the record names":
        "只有与记录写明的另一产品一起运行，或在记录写明的平台上运行时，才受影响",
    "the CVE is disputed": "该 CVE 有争议",
    "if NVD has it as a product, --product vendor:product:version checks that (binwitness products TEXT finds the name)":
        "如果 NVD 把它列为产品，可用 --product vendor:product:version 核对（用 binwitness products TEXT 查找名称）",
    "it is first-party, so advisories of a package were not looked up": "它是自有的，因此没有查询包的公告",
    "the name of its package is on no public list, so there are no advisories of that to look up": "公开名单中没有其包名，因此没有查询包的公告",
    "it could not be identified, so advisories of a package were not looked up": "它未能识别，因此没有查询包的公告",
    "it does not say what package it is, so advisories of one were not looked up": "它没有说明自己是哪个包，因此没有查询包的公告",
    # reachability.py
    "not analysed: {reason}": "未分析：{reason}",
    "one of {names} or {n} more": "（{names} 及另外 {n} 个中的任意一个）",
    "one of {names}": "（{names} 中的任意一个）",
    "{n} target class(es)": "{n} 个目标类",
    "{n} of {total} target classes (the others not searched: shadowed by the application's classes of the same name)":
        "{total} 个目标类中的 {n} 个（其余没有查找：被应用自己的同名类遮住）",
    "{n} of {total} target classes (the others not searched)": "{total} 个目标类中的 {n} 个（其余没有查找）",
    "no path found from {entries} entry classes to {aimed} ({sources})": "从 {entries} 个入口类到{aimed}未发现路径（{sources}）",
    "a path if {classes} were created outside the analysis": "如果在分析范围之外创建了 {classes} 的实例，则存在路径",
    "some fix commits could not be read": "部分修复提交无法读取",
    "{n} other application(s) holding it not searched": "另有 {n} 个含有它的应用没有查找",
    "only Java components are analysed": "只分析 Java 组件",
    "the application this component is part of holds no application code to search from: every class in it belongs to an identified library":
        "该组件所在的应用中没有可作为查找起点的应用代码：其中每个类都属于已识别的库",
    "the application this component is part of holds application code, but none of its class files could be read":
        "该组件所在的应用中有应用代码，但它的类文件一个也无法读取",
    "the classes of this component are not known: none were read from its jar, or it was found by a declaration alone":
        "不清楚该组件含有哪些类：没有从它的 jar 中读出类，或者它只是凭声明发现的",
    "neither a fix commit that could be read nor the advisory's text names a class this component holds":
        "能够读取的修复提交和公告正文都没有点名该组件含有的类",
    "the classes the fix or advisory names hold only compile-time constants, which the compiler copies into their callers, so class-level reachability "
    "cannot tell whether they are used":
        "修复或公告点名的类只含编译期常量，编译器会把它们复制到使用处，因此在类的层面无法判断它们是否被使用",
    "reachability analysis was turned off for this scan": "本次扫描关闭了可达性分析",
    "the application's classes folder holds a class of the name of each target this component holds, which the application's class loader loads instead of "
    "the component's copy":
        "该组件含有的每个目标类，在应用的类目录中都有同名类，应用的类加载器会加载后者，而不是组件中的那份",
    "no fix commit or pull request of its project is cited": "公告没有引用其项目的修复提交或拉取请求",
    "a fix commit or pull request that is cited could not be read": "所引用的某个修复提交或拉取请求无法读取",
    "the classes that the fix changed are not in this component": "修复所改动的类不在该组件中",
    "in the folders known to hold main code (src/main/java, java), the fix changed no class that was there before":
        "在已知存放主代码的文件夹（src/main/java、java）中，修复没有改动任何此前已有的类",
    "not Java": "不是 Java",
    "no application code": "没有应用代码",
    "application code unreadable": "应用代码无法读取",
    "classes not read": "没有读到类",
    "no fix or named class": "未能从修复提交或公告确定目标类",
    "constants-only class": "类中只有常量",
    "turned off": "已关闭",
    "shadowed by the application's class": "被应用的同名类遮住",
    # registries.py
    "{packages} from {hosts} not looked up ({because})": "来自{hosts}的{packages}未查询（{because}）",
    "taken for your own, for nothing from there is known as public": "视为自有，因为没有依据表明来自该处的包是公开的",
    "taken for your own, for no public list has the name": "视为自有，因为公开名单中没有该名称",
    "their names are on no public list, so they were not sent": "公开名单中没有这些名称，因此没有发送",
    "a folder of the project": "项目内的文件夹",
    "a file or a folder beside the project": "项目旁的文件或文件夹",
    # report.py
    "{outcome} on {day} ({asked}): {n:,} findings counted, {accepted:,} accepted; a vulnerability in several components is one for each":
        "{day} {outcome}（{asked}）：计入 {n:,} 项，已接受 {accepted:,} 项；同一发现涉及几个组件时分别计项",
    "As far as the scan can tell, what was delivered is libraries and no application of its own.":
        "就本次扫描所能判断的，交付物中只有库，没有交付方自己的应用。",
    "{product} was looked up as a product, by the version ranges in NVD's records: {n:,} of {records:,} cover this version":
        "已把 {product} 作为产品，按 NVD 记录中的版本范围查询：{records:,} 条中有 {n:,} 条覆盖这个版本",
    "Of {pairs}, {n:,} have a potential path from the application's classes to those with the flaw, for {without:,} no path was found, and {not_analysed} "
    "could not be analysed":
        "在{pairs}中，{n:,} 对有从应用的类到含缺陷的类的潜在路径，{without:,} 对未发现路径，{not_analysed} 对未能分析",
    "{n:,}: {ids}": "{n:,} 条：{ids}",
    "a potential path, confirmed by bytecode: {chain}": "潜在路径，经字节码确认：{chain}",
    "a potential path, in part inferred: {chain}": "潜在路径，部分为推断：{chain}",
    "{severity}, known to be exploited": "{severity}，已知被利用",
    "{component} (for development)": "{component}（开发依赖）",
    "step {n}": "第 {n} 步",
    "section 1": "第 1 节",
    "Scanned {day} {time} UTC with binwitness {version}.": "{day} {time}（UTC）由 binwitness {version} 扫描。",
    "This page was written by binwitness {version}. What the scan did not record is not on it.": "本页由 binwitness {version} 生成；扫描时没有记录的内容，本页也没有。",
    "{name} {n:,}": "{name} {n:,}",
    "{n:,} ({of_each})": "{n:,}（{of_each}）",
    "{n:,}": "{n:,}",
    "Nothing in this section means that there is no vulnerability: it is where the scan did not look, or could not tell. The same file can be "
    "in more than one of the lists.":
        "本节的任何内容都不表示没有漏洞：这里列出的是本次扫描没有查看或无法判断的地方。同一个文件可能同时出现在多个列表中。",
    "The application itself": "应用本身",
    "Advisories that name a project and not the module": "只写明项目、没有写明模块的公告",
    "Its vulnerabilities were not looked up.": "没有查询它的漏洞。",
    "{text}, and {n:,} more state no version": "{text}，另有 {n:,} 条没有写明版本",
    "{text} ({link})": "{text}（{link}）",
    "NVD's records that no advisory ties to a package were not looked at: {reason}.": "没有查看 NVD 中未被公告归到具体包的记录：{reason}。",
    "{n:,} components could not be looked for there, since what NVD calls them is not known.": "有 {n:,} 个组件无法在其中查找，因为不清楚 NVD 如何称呼它们。",
    "{n:,} CVEs are attributed to a project that, going by the groupId, the delivery may hold modules of, and nothing tells which of its modules has the flaw. The vendor's "
    "advisory has to be read for each. They are not counted above.":
        "有 {n:,} 个 CVE 归到某个项目，按 groupId 判断，交付物中可能有该项目的模块，但没有依据说明缺陷在哪个模块中。须逐条查阅厂商公告。它们未计入上面的数量。",
    "In the words of the scan. Some say more on what is above.": "以下为扫描时记录的警告，其中有些是对上文的补充。",
    "none {there}": "{there}没有剩余",
    "{n:,} {there}: {ids}": "{there}还有 {n:,} 条：{ids}",
    "{n:,} {there}": "{there}还有 {n:,} 条",
    "{step} goes past {version}: {reasons}": "{step}越过了 {version}：{reasons}",
    "{fixed} (from the advisory of {name})": "{fixed}（来自 {name} 的公告）",
    "{fixed}; see {steps}": "{fixed}；见{steps}",
    "{place} and {n:,} more places": "{place} 及另外 {n:,} 处",
    "{name} of {date}": "{name}（{date}）",
    "Written by binwitness {version} from {file}, which has all of this and more: where each component was found, the hashes of its files, and what the "
    "advisories say of each version.":
        "本报告由 binwitness {version} 根据 {file} 生成，该文件包含以上全部内容及更多信息：每个组件所在的位置、其文件的哈希值，以及公告对每个版本的说明。",
    "The scan sent nothing to services on the network": "本次扫描没有向网络上的服务发送任何内容",
    "The scan sent {names} to {services} on the network": "本次扫描向网络上的 {services}发送了 {names}",
    "{text} in {n:,} requests, all of them without a usable answer":
        ("{text}，共 {n:,} 个请求，没有可用的答复", "{text}，共 {n:,} 个请求，全部没有可用的答复"),
    "{text} in {n:,} requests, {unanswered} of them without a usable answer": "{text}，共 {n:,} 个请求，其中 {unanswered} 个没有可用的答复",
    "{text}; {file} has each request, and the {n:,} that were held back, with the reason.":
        "{text}；{file} 记录了每个请求，以及没有发出的 {n:,} 个及其原因。",
    "{text}; {file} has each request.": "{text}；{file} 记录了每个请求。",
    "Vulnerabilities and components: {names}": "漏洞与组件：{names}",
    "and {n:,} more, in {file}": "另有 {n:,} 个，见 {file}",
    "and {n:,} more, under {field} in {file}": "另有 {n:,} 个，见 {field}（在 {file} 中）",
    "{n:,} {what}": "{what} {n:,}",
    "Components": "组件数",
    "Vulnerabilities": "漏洞",
    "Not looked up or not known": "未查询或不清楚的内容",
    "Vulnerabilities and components": "漏洞与组件",
    "1. What was not looked up, and what is not known": "1. 未查询和不清楚的内容",
    "Components known by weaker evidence": "识别依据较弱的组件",
    "Records that may concern these components": "可能与这些组件有关的记录",
    "Whether the application can reach a flaw": "应用能否到达含缺陷的代码",
    "Warnings of the scan": "扫描警告",
    "Every lookup that the scan made was answered, and none was turned off.": "本次扫描的每项查询都得到了答复，也没有关闭任何一项查询。",
    "{what}, in {n:,} places": "{what}，位于 {n:,} 处",
    "{what} (a gate with --fail-on-kev exits with 4 for it)": "{what}（带 --fail-on-kev 的门禁会因此以 4 退出）",
    "{id} ({severity})": "{id}（{severity}）",
    "It was not looked into (--no-reachability).": "没有分析（--no-reachability）。",
    "{n:,} pairs of a vulnerability and a component it is in": "{n:,} 对漏洞与其所在组件",
    "Of those without a path, {n:,} were only partly searched: some fix commits could not be read, or some classes with the flaw or some applications were "
    "not searched. Section 3 says which.":
        "未发现路径的各对中，有 {n:,} 对只查找了一部分：部分修复提交无法读取，或者部分含缺陷的类、部分应用没有查找。具体见第 3 节。",
    "2. What to change": "2. 需要的改动",
    "Not known: vulnerabilities were not looked up.": "不清楚：没有查询漏洞。",
    "Not known: no component could be checked for vulnerabilities.": "不清楚：没有一个组件能够核对漏洞。",
    "In the order to take the steps in: malicious packages, then what is known to be exploited, then by severity. The versions were weighed by the "
    "advisories alone; whether the application works with them was not tried.":
        "各步按处理的先后排列：先是恶意包，其次是已知被利用的，其余按严重等级。选取版本时只依据公告；应用与这些版本能否一起工作，没有试过。",
    "Without advice": "没有升级建议的组件",
    "For these no upgrade could be verified; each says why.": "以下各项没有能够核实的升级版本，原因分别列出。",
    "For these no upgrade could be verified.": "以下各项没有能够核实的升级版本。",
    "severity {severity}": "{severity}",
    "known to be exploited": "已知被利用",
    "{n:,} with a potential path from the application": "{n:,} 条有从应用出发的潜在路径",
    "no potential path from the application was found": "没有找到从应用出发的潜在路径",
    "no potential path from the application was found, and {n:,} of {of:,} could not be analysed": "没有找到从应用出发的潜在路径，{of:,} 条中有 {n:,} 条无法分析",
    ("Why", "of a step"): "依据",
    "{number}. {step}": "第 {number} 步：{step}",
    "To be done {condition}.": "本步{condition}。",
    "{ids}: {reason}": "{ids}：{reason}",
    "until {date}": "有效期至 {date}",
    "does not hold: {why}": "无效：{why}",
    "not used: {why}": "没有用到：{why}",
    "Vulnerability": "漏洞编号",
    "Component": "组件",
    "Accepted by": "风险接受人",
    "Because": "接受理由",
    "Holds": "是否有效",
    "3. The vulnerabilities, and what each rests on": "3. 漏洞及其依据",
    "They were not looked up.": "没有查询漏洞。",
    "Not known: no component could be checked. Section 1 says why.": "不清楚：没有一个组件能够核对。原因见第 1 节。",
    "None was found in what was looked up. Section 1 says what was not.": "在已查询的内容中没有发现漏洞。没有查询的内容见第 1 节。",
    "Each is there because an advisory names the package and covers the version. How the component is known says how sure the version is:":
        "以下每一条都有公告指明该包，并且覆盖所用的版本。组件的识别依据说明版本有多可靠：",
    "Matched by the version ranges in NVD's records, which are wider than the flaw at times. They are not counted above.":
        "按 NVD 记录中的版本范围匹配，这些范围有时大于缺陷的实际范围。它们未计入上面的数量。",
    "severity {severity} ({score})": "{severity}（{score}）",
    "the rating follows the word of an advisory: by the score it would be {severity}": "等级依据公告给出的级别，按评分应为{severity}",
    "a malicious package": "恶意包",
    "only in development dependencies": "只在开发依赖中",
    "only in components known by a trace": "只在凭残留的版本号识别的组件中",
    "{what}: {told}": "{what}：{told}",
    "Found in": "所在位置",
    "Known by": "识别依据",
    "Brought in by": "由谁带入",
    "Fixed in": "修复版本",
    "Why later": "为何取更高版本",
    "Reached": "可达性",
    "Accepted": "风险接受",
    "4. The components": "4. 组件",
    "None was found.": "没有找到组件。",
    "{n:,} known, not all looked up": "已知 {n:,} 条，没有全部查询",
    "not asked": "没有发送查询",
    "INCOMPLETE: not everything could be looked up or read; see {section}": "不完整：并非所有内容都能查询或读取；见{section}",
    "see {section}": "见{section}",
    "Known to be exploited": "已知被利用",
    "Malicious packages": "恶意包",
    "Gate": "门禁",
    "Reviews": "审阅记录",
    "records that could not be read in {file}; what they conclude is not part of this report": "{file} 中的记录无法读取；记录的结论不包含在本报告中",
    "{n:,} records in {file}; what they conclude is not part of this report": "{file} 中有 {n:,} 条记录；记录的结论不包含在本报告中",
    "What was scanned": "扫描对象",
    "Size": "大小",
    "Left out at the user's wish (--exclude): {patterns}.": "按使用者的要求排除（--exclude）：{patterns}。",
    "What {n:,} {ecosystem} project files ask for is not in this result, so its vulnerabilities are not either.":
        "{n:,} 个 {ecosystem} 项目文件所要求的包不在本结果内，它们的漏洞也不在。",
    "{what}: of {n:,} packages that they import, it is not known which versions are used, nor what vulnerabilities those have. Where each is imported first:":
        "{what}：导入的包中有 {n:,} 个，用的是哪个版本、有哪些漏洞，无从得知。每个包首次导入的位置：",
    "{n:,} {ecosystem} packages that a project asks for were not found in it: {follows}.": "项目需要的 {n:,} 个 {ecosystem} 包没有在其中找到：{follows}。",
    "{n:,} jars were taken for the deliverer's own code, for which there are no public advisories.":
        "{n:,} 个 jar 视为交付方自己的代码，没有针对它们的公开公告。",
    "{n:,} scripts taken for the project's own source and not looked up.": "{n:,} 个脚本视为项目自己的源代码，没有查询。",
    "{n:,} jars of a Java runtime were skipped.": "跳过了 {n:,} 个 Java 运行时的 jar。",
    "{n:,} folders that a build tool keeps for itself were skipped.": "跳过了 {n:,} 个构建工具自用的文件夹。",
    "{application}: what NVD's records say of it as a product was looked at; those that may concern it are in {file}.":
        "{application}：已查看 NVD 中把它作为产品的记录；可能与它有关的列在 {file} 中。",
    "{n:,} jars could not be identified, so no vulnerability of them was looked up. Libraries that are recognised inside of one are components of their "
    "own. They are in the table below.":
        "{n:,} 个 jar 未能识别，因此没有查询其漏洞。在其中识别出的库各自作为组件列出。这些 jar 列在下表中。",
    "{n:,} packed scripts whose contents nothing in the delivery tells.": "{n:,} 个打包脚本，交付物中没有任何内容说明其中含有什么。",
    "Jar": "jar 文件",
    "Why": "原因",
    "What it says of itself": "自述信息",
    "{n:,} components known by a trace alone: {what}.": "{n:,} 个组件只凭残留的版本号识别：{what}。",
    "{component} ({jar})": "{component}（{jar}）",
    "Named by the advisory": "公告点名的坐标",
    "Delivered, going by the groupId": "交付物中按 groupId 对应的组件",
    "Severity": "等级",
    "A path is no proof that the flaw can be exploited, and no path found is no proof that it cannot: whether an attacker's input gets there, and whether "
    "privileges, configuration and environment allow it, was not judged.":
        "有路径不能证明缺陷可以被利用，未发现路径也不能证明缺陷不能被利用：攻击者的输入能否到达该处，权限、配置和环境是否允许，都没有判断。",
    "Not known: which version to go to was not looked up.": "不清楚：没有查询应升级到哪个版本。",
    "Some steps go past a version that an advisory names as fixed. “Not lower” says what is with that one, and {field} in {file} names all of it.":
        "有些步骤越过了公告写明的修复版本。“未取更低版本”一项说明该版本还存在什么问题，{field}（在 {file} 中）列有全部内容。",
    "One vulnerability can be in several components, or in two versions of the same one. Each step says what it clears in its own, so the numbers of the "
    "steps can add up to more than the vulnerabilities there are.":
        "同一个漏洞可能存在于几个组件中，或存在于同一组件的两个版本中。每一步写的是它在自己所改的组件中解决的条数，因此各步的数字之和可能大于漏洞总数。",
    "Risks that were accepted": "已接受的风险",
    "Worst": "最高等级",
    "Clears": "解决",
    "Remains": "仍然存在",
    "Brings in": "新带来",
    "Not lower": "未取更低版本",
    "Fixed elsewhere": "其他坐标的修复版本",
    "Merged into": "合并进",
    "To be known": "注意事项",
    "Of the products that the user named": "使用者指定的产品",
    "known to be exploited (in CISA's catalog since {date})": "已知被利用（{date} 列入 KEV 目录）",
    "{summary}": "公告原文：{summary}",
    "Also known as": "别名",
    "Advisory": "安全公告",
    "Published": "公布日期",
    "Severity from": "等级来源",
    "{kind}: {meaning}": "{kind}：{meaning}",
    "by {who} until {date}: {reason}": "由 {who} 接受，有效期至 {date}：{reason}",
    "What it is": "漏洞描述（原文）",
    "NVD's range": "NVD 的版本范围",
    "{what}: {n:,}": "{what}：{n:,}",
    "local copies {sources}": "本地副本 {sources}",
    "answers from {sources}": "来自 {sources} 的答复",
    "Data on vulnerabilities: {sources}.": "漏洞数据：{sources}。",
    "Other data: {sources}.": "其他数据：{sources}。",
    "{n:,} names": "{n:,} 个名称",
    "{n:,} services": "{n:,} 个服务",
    "not known: the CISA KEV catalog could not be read": "不清楚：CISA KEV 目录无法读取",
    "Changes to make": "需要的改动",
    "each source with its date": "各来源及其日期",
    "its source": "数据来源",
    "Vulnerability data": "漏洞数据",
    "{n:,} packages from {hosts} were taken for the deliverer's own and not looked up: nothing from there is known as public.":
        "来自 {hosts} 的 {n:,} 个包视为交付方自有，没有查询：没有依据表明来自该处的包是公开的。",
    "{n:,} packages from a folder of the project were taken for the deliverer's own and not looked up: no public list has the name.":
        "来自项目内文件夹的 {n:,} 个包视为交付方自有，没有查询：公开名单中没有该名称。",
    "listed apart": "单独列出",
    "{n:,} jars: each {what}.": "{n:,} 个 jar：{what}。",
    "{n:,} CVE records ({severities}) may concern a component, but no advisory ties them to the package, and nobody confirmed it. They are leads for a "
    "manual check, are not counted among the vulnerabilities, and are listed in {file}.":
        "有 {n:,} 条 CVE 记录（{severities}）可能与某个组件有关，但没有公告把它们归到该包，也没有人确认过。它们是候选（待人工核对，不计入漏洞数），列在 "
        "{file} 中。",
    "{component} (not known whether it is of that project)": "{component}（不确定是否属于该项目）",
    "{text} ({reasons}).": "{text}（{reasons}）。",
    "The result has no advice for the vulnerabilities in section 3.": "本结果没有针对第 3 节中漏洞的建议。",
    "No vulnerability was found that calls for a change. Section 1 says where nobody looked.": "没有发现需要改动的漏洞。没有查看的地方见第 1 节。",
    "none": "无",
    "Inside": "内含组件",
    "Artifacts": "构件",
    "{versions}, as the advisories say": "{versions}（公告写明）",
    "License": "许可证",
    "of {first} to {last}: {sources} is at the end": "{first} 至 {last}；{sources}见文末",
    "of {date}: {sources} is at the end": "{date}；{sources}见文末",
    "{n:,} bytes": "{n:,} 字节",
    "nothing": "无",
    "Among NVD's records that no advisory ties to a package, none was found that may concern one of these.":
        "在 NVD 中未被公告归到具体包的记录里，没有找到可能与这些组件有关的。",
    "and {n} more": "另有 {n} 个",
    "{n:,} steps": "{n:,} 步",
    "none: a directory": "无（目录）",
    "the file is a published one, byte for byte": "该文件就是已发布的文件，逐字节相同",
    "every entry in the file is that of a published one": "文件内的每个条目都与已发布文件中的相同",
    "the file itself, a lock file or the metadata of an installed package says so, and nothing else confirms it":
        "只有文件自身、锁文件或已安装包的元数据这样写，没有其他依据证实",
    "only version information in a file tells of it, and that file can be the library itself or what it was merged or packed into":
        "依据只有某个文件中的版本信息，该文件可能就是这个库本身，也可能是合并或打包了它的文件",
    "exact": "与发布文件一致",
    "content": "包内各文件与发布文件一致",
    "declared": "仅凭声明",
    "trace": "只凭残留的版本号识别",
    "differs from the published artifact of its name and version: what was changed in it is not known": "与同名同版本的已发布构件不同，其中改动了什么不清楚",
    "gives itself coordinates that are not published: whether it is what it says was not confirmed": "自己写明的坐标没有发布过，是否如其所写没有得到证实",
    "was not compared with the published artifact": "没有与已发布的构件比对",
    "gives itself coordinates that are on no public list, so nobody was asked whether they are published":
        "自己写明的坐标不在任何公开名单中，因此没有查询它是否发布过",
    "file": "文件",
    "directory": "目录",
    "failed": "未通过",
    "could not tell": "无法确定",
    "passed": "通过",
    "Vulnerabilities were not looked up at all (--no-vulns).": "完全没有查询漏洞（--no-vulns）。",
    "Which version to go to was not looked up (--no-upgrades).": "没有查询应升级到哪个版本（--no-upgrades）。",
    "Licenses were not looked up (--no-licenses).": "没有查询许可证（--no-licenses）。",
    "Scripts were not looked up (--no-js).": "没有查询脚本（--no-js）。",
    "What has a Maven group that starts with {prefixes} was not looked up: the user named it as the deliverer's own.":
        "Maven groupId 以 {prefixes} 开头的没有查询：使用者指明它们为交付方自有。",
    "What has a jar name that starts with {prefixes} was not looked up: the user named it as the deliverer's own.":
        "jar 名称以 {prefixes} 开头的没有查询：使用者指明它们为交付方自有。",
    "What has a npm name that starts with {prefixes} was not looked up: the user named it as the deliverer's own.":
        "npm 包名以 {prefixes} 开头的没有查询：使用者指明它们为交付方自有。",
    "What has a Python name that starts with {prefixes} was not looked up: the user named it as the deliverer's own.":
        "Python 包名以 {prefixes} 开头的没有查询：使用者指明它们为交付方自有。",
    "and {n:,} more places": "及另外 {n:,} 处",
    "and {n:,} more components": "及另外 {n:,} 个组件",
    "in what is inside": "内含的组件中",
    "in these artifacts": "这些构件中",
    "in this product": "该产品中",
    "in this component": "该组件中",
    # uncovered.py
    "neither the versions asked for nor their vulnerabilities are in this result": "所需的版本及其漏洞都不在本结果内",
    "{what}, not looked up: {names}": "{what}，没有查询：{names}",
    "not looked up or read: {parts}": "没有查询或读取：{parts}",
    "{scripts} whose contents are not known: {names}": "内容不清楚的{scripts}：{names}",
    "what {n} packages of the requirements files bring in": "requirements 文件中的 {n} 个包所带入的包",
    "{packages} asked for and not found: {names}": "项目需要而没有找到的{packages}：{names}",
    "{number} without a match by what the file says it is, which npm does not confirm, {different} different in all: {names}":
        "{number} 个没有匹配的脚本，按文件自述的名称和版本列出，npm 未能证实，共 {different} 种：{names}",
    "{number} the same as a file that a package has only among its examples, its tests or what it carries of others, from {different} versions of packages in "
    "all: {names}": "{number} 个脚本与某个包中的文件相同，但该文件只见于包内的示例、测试或所带的他人代码，共涉及 {different} 个包版本：{names}",
    "{number} without a match by what the file says it is, which npm does not confirm: {names}":
        "{number} 个没有匹配的脚本，按文件自述的名称和版本列出，npm 未能证实：{names}",
    "{number} the same as a file that a package has only among its examples, its tests or what it carries of others: {names}":
        "{number} 个脚本与某个包中的文件相同，但该文件只见于包内的示例、测试或所带的他人代码：{names}",
    "{n} requirements without an exact version": "{n} 条没有写明确切版本的依赖要求",
    "{n} scripts of packages whose version could not be told": "{n} 个所属包的版本无法判断的脚本",
    "{n} packages that do not come from the registry": "{n} 个不是来自包仓库的包",
    "{n} components": "{n} 个组件",
    "{n} container images": "{n} 个容器镜像",
    "{n} Maven packages": "{n} 个 Maven 包",
    "{n} public Maven packages": "{n} 个公开的 Maven 包",
    "{n} packed scripts": "{n} 个打包脚本",
    "{n} scripts": "{n} 个脚本",
    "{n} jars": "{n} 个 jar",
    "{n} files": "{n} 个文件",
    "{n} lock files": "{n} 个锁文件",
    # upgrades.py
    "{reason} {ids}": "{reason} {ids}",
    "{reason} (of {names})": "{reason}（{names}）",
    "and {n} more for {component}, lower than these (lower_fixed_versions in binwitness.json)":
        "{component} 另有 {n} 个比它们更低的版本（见 binwitness.json 中的 lower_fixed_versions）",
    "and {n} more, lower than these (lower_fixed_versions in binwitness.json)":
        "以及另外 {n} 个比它们更低的版本（见 binwitness.json 中的 lower_fixed_versions）",
    "remove-malicious": "移除恶意包",
    "upgrade": "在同一版本线内升级",
    "upgrade-across-major": "需要跨版本线升级",
    "relocated": "坐标已迁移",
    "partial": "只能解决一部分",
    "no-published-fix": "没有已发布的版本能再避开更多公告",
    "unverified": "没有核对",
    "malicious package: remove it; no version of it is an upgrade": "恶意包：请移除；它的任何版本都不算升级",
    "a later release on the same line is outside every advisory of this package": "同一版本线上有更晚的版本不在该包任何公告的影响范围内",
    "only a later major line leaves out more advisories; compatibility is not assessed": "只有更高的主版本线能避开更多公告；兼容性未评估",
    "the package moved to new coordinates, and a release there leaves out more advisories than any release of the old ones":
        "该包的坐标已迁移，新坐标下有版本比旧坐标的任何版本都能避开更多公告",
    "the best release on this line still falls inside some advisories, and no other line does better":
        "这条版本线上最好的版本仍在部分公告的影响范围内，其他版本线也不比它好",
    "no published version of this coordinate leaves out more advisories: replace or remove it": "这个坐标没有已发布的版本能再避开更多公告：请替换或移除",
    "no upgrade could be verified, for the reason given: a version list or an advisory that could not be read, for one":
        "没有能够核实的升级版本，原因见所列说明，例如版本列表或公告无法读取",
    "only a later 0.y line leaves out more advisories, and below 1.0 a new minor release may change the API; compatibility is not assessed":
        "只有更高的 0.y 版本线能避开更多公告，而在 1.0 以下，新的次版本可能改动接口；兼容性未评估",
    "not published": "没有发布过",
    "not in the local hash index, which does not tell whether it was published": "不在本地哈希索引中，而该索引不能说明它是否发布过",
    "deprecated by who publishes it": "已被发布方弃用",
    "withdrawn by who published it": "已被发布方撤回",
    "published as a pre-release only": "只发布过预发布版",
    "not published in the build that is in use": "没有发布过在用的这种构建",
    "the artifacts share no version of that number": "这些构件没有共同发布过这个版本",
    "still has": "仍有",
    "brings in": "会新带来",
    "nothing says that its line has the fix of": "没有依据说明其所在的版本线已修复",
    "why it is not the target is not known": "不清楚它为何不是目标版本",
    # vulns.py
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "unknown": "等级未知",
    ("malicious package", "of a severity"): "恶意包",
    ("advisory", "of a severity"): "公告",
    ("CVSS v3 base score", "of a severity"): "CVSS v3 基础评分",
    ("none", "of a severity"): "没有来源给出等级",
    # licenses.py
    # gate.py
    "{vulnerability} is {ids} in this component: name the CVE, in an entry for each that is accepted":
        "{vulnerability} 在该组件中对应 {ids}：请写明 CVE 编号，每接受一个写一条",
    "it was accepted until {until}": "接受的有效期到 {until} 为止",
    "it is known to be exploited, and the entry does not say `known-exploited: yes`": "它已知被利用，而该条记录没有写明 `known-exploited: yes`",
    "the entry does not say `known-exploited: yes`, and whether it is known to be exploited could not be looked up":
        "该条记录没有写明 `known-exploited: yes`，而它是否已知被利用未能查询",
    "{vulnerability} is told as {ids}: name that": "{vulnerability} 在结果中列为 {ids}：请写该编号",
    "what was accepted is version {version}": "当时接受的是 {version} 版本",
    "this scan has no such finding in that component": "本次扫描在该组件中没有这条发现",
    "this scan has no such component": "本次扫描没有这个组件",
    # unplaced.py
    "not delivered": "jar 未随交付物提供",
    "no jar of this version": "该坐标没有这个版本的 jar",
    "no jar": "该坐标不提供 jar",
    "no jar known": "未发现该坐标有 jar",
    "split off later": "后来才拆分出来的模块",
    "not known whether it has a jar": "不清楚该坐标是否有 jar",
}

# By the code of what a scan writes into its result: the English of this version, and the Chinese.
BY_CODE: dict[str, tuple[str, Template]] = {
    # wording.py
    "first-few": ("{names} and {n} more", "{names} 及另外 {n} 个"),
    # archive.py
    "system-package": (
        "a package of the system, an installer or a disk image, not opened: unpack it and scan the directory",
        "操作系统的软件包、安装程序或磁盘镜像，没有打开：请解包后扫描所得目录"),
    "too-large": ("larger than {n} bytes, skipped", "大于 {n} 字节，已跳过"),
    "likely-bomb": ("expands {times}:1 to {n} bytes, skipped as a likely decompression bomb", "按 {times}:1 展开到 {n} 字节，疑似解压炸弹，已跳过"),
    "at": ("{where}: {what}", "{where}：{what}"),
    "names-read-as-gbk": (
        "the zip does not say in which encoding {n} file names are: they were read as GBK, which Chinese Windows packs in",
        "压缩包没有写明 {n} 个文件名的编码：按中文 Windows 打包时所用的 GBK 读取"),
    "directory-not-read": ("directory cannot be read ({why}), not scanned", "目录无法读取（原始诊断：{why}），没有扫描"),
    "links-to-nothing": ("{n} symbolic links lead to what it does not hold ({names})", "{n} 个符号链接指向其中没有的内容（{names}）"),
    "no-rar": ("neither a RAR archive nor a resource adapter (zip), skipped", "既不是 RAR 压缩包，也不是资源适配器（zip），已跳过"),
    "pyinstaller": (
        "a program made with PyInstaller, not opened: the Python packages in it are not in this result",
        "用 PyInstaller 制作的程序，没有打开：其中的 Python 包不在本结果内"),
    "no-extractor": ("no rar/7z extractor found (install unrar, 7z or bsdtar), skipped", "没有找到 rar/7z 解压程序（请安装 unrar、7z 或 bsdtar），已跳过"),
    "names-missing-layers": ("names {n} layers that are not there", "写明了 {n} 个其中没有的层"),
    "no-regular-file": ("not found or not a regular file, skipped", "没有找到，或不是普通文件，已跳过"),
    "directory-not-entered": ("directory cannot be entered ({why}), not scanned", "目录无法进入（原始诊断：{why}），没有扫描"),
    "nested-too-deep": ("nested deeper than {n} archives, not opened", "嵌套超过 {n} 层归档，没有打开"),
    "cannot-open": ("cannot open ({why})", "无法打开（原始诊断：{why}）"),
    "listed-not-whole": ("{n} of the files it lists are not whole in it: it is cut short or damaged", "它列出的文件中有 {n} 个在其中不完整：被截断或已损坏"),
    "tar-ends-early": (
        "ends without the mark a tar ends with: it is cut short or damaged, what is before it was read",
        "末尾没有 tar 的结束标记：被截断或已损坏，此前的内容已读取"),
    "manifest-json": ("the image's manifest.json {problem}", "镜像的 manifest.json {problem}"),
    "index-json-not-read": ("OCI index.json cannot be read", "OCI 的 index.json 无法读取"),
    "manifest-not-read": ("manifest {digest} cannot be read, skipped", "清单 {digest} 无法读取，已跳过"),
    "layer-not-read": ("a layer cannot be read ({why}), image skipped", "有一层无法读取（原始诊断：{why}），已跳过该镜像"),
    "extractor-failed": ("{name} failed ({why})", "{name} 运行失败（原始诊断：{why}）"),
    "cannot-be-read": ("cannot be read", "无法读取"),
    "broken-link": ("broken symbolic link, skipped", "失效的符号链接，已跳过"),
    "link-to-nothing": ("a symbolic link to {target}, which the archive does not hold", "符号链接指向 {target}，而归档中没有这个文件"),
    "self-extracting": (
        "a script with packed data behind it (a self-extracting installer), not opened",
        "后面附有打包数据的脚本（自解压安装程序），没有打开"),
    "manifest-missing": ("manifest {digest} is missing from the layout, skipped", "布局中缺少清单 {digest}，已跳过"),
    "lacks-layers": ("<{image}> lacks {n} of its layers, skipped", "<{image}> 缺少 {n} 层，已跳过"),
    "extractor-too-slow": ("{name} did not finish in {n} minutes, skipped", "{name} 在 {n} 分钟内没有完成，已跳过"),
    "image-metadata-not-read": ("cannot read image metadata ({why})", "无法读取镜像的元数据（原始诊断：{why}）"),
    "layer-ends-early": (
        "a layer ends without the mark a tar ends with: it is cut short or damaged, what is before it was read",
        "有一层末尾没有 tar 的结束标记：被截断或已损坏，此前的内容已读取"),
    # localdb.py
    "dataset-not-installed": (
        "the local {name} dataset is not installed (binwitness db sync {what})",
        "没有安装本地数据集 {name}（binwitness db sync {what}）"),
    "dataset-without-index": (
        "the local {name} dataset predates the CVE index candidates need (binwitness db sync {name})",
        "本地数据集 {name} 版本较旧，没有查找候选所需的 CVE 索引（binwitness db sync {name}）"),
    "recent-hashes-missing": (
        "the local maven-hashes dataset lacks its file {file}: jars published after {date} are not in it; run `binwitness db sync maven-hashes`",
        "本地数据集 maven-hashes 缺少文件 {file}：{date} 以后发布的 jar 不在其中；请运行 `binwitness db sync maven-hashes`"),
    "stale-datasets-each": (
        "local datasets were last synced {ages} days ago; run `binwitness db sync`",
        "各本地数据集距上次同步的天数：{ages}；请运行 `binwitness db sync`"),
    "stale-datasets": (
        "local datasets {names} were last synced {days} days ago; run `binwitness db sync`",
        "本地数据集 {names} 上次同步是在 {days} 天前；请运行 `binwitness db sync`"),
    # maven.py
    "file-name": ("file name", "文件名"),
    # net.py
    "not-in-the-cache": ("not in the cache (offline)", "缓存中没有（离线）"),
    "no-answer-in-the-cache": ("{address}", "{address}"),
    "diagnostic": ("{text}", "原始诊断：{text}"),
    "not-known-what-it-tells": ("{url}: not asked, for it is not known what that would tell", "{url}：没有请求，因为不清楚这会透露什么"),
    "not-known-to-be-public": ("{name} is not known to be public, so it was not asked for", "不确定 {name} 是否公开，因此没有查询"),
    "one-of-the-names-kept": ("{name} is one of the names that are not sent out, so it was not asked for", "{name} 属于不对外发送的名称，因此没有查询"),
    "it-names-what-is-not-public": ("{url}: not asked, for what it names is not known to be public", "{url}：没有请求，因为不确定其中的名称是否公开"),
    "sent-on-to-a-public-service": (
        "{asked}: sent on to a public service, which is not told names that are not known to be public",
        "{asked}：服务要求转到另一个公共服务；不确定是否公开的名称不发送给公共服务，因此没有转去查询"),
    "sent-on-to-a-host": (
        "{asked}: sent on to {host}, which is not told names that are not known to be public",
        "{asked}：服务要求转到 {host}；不确定是否公开的名称不发送给该主机，因此没有转去查询"),
    "host-does-not-answer": ("{asked}: {host} does not answer ({why})", "{asked}：{host} 没有应答（原始诊断：{why}）"),
    # npm.py
    "lists-no-packages": ("names dependencies and lists no packages", "写有依赖，却没有列出任何包"),
    "no-lockfile-version": ("states no lockfileVersion, as pnpm's do", "没有写明 lockfileVersion，而 pnpm 的锁文件都会写明"),
    "ends-too-early": ("ends before what its packages need: it may have been cut short", "还没有写到其中各包所需的内容就结束了：可能被截断"),
    "not-as-yarn-writes": ("is not written as yarn writes it", "不是 yarn 写出的格式"),
    "not-as-pnpm-lists": ("lists packages in a way pnpm does not", "列出包的方式与 pnpm 不同"),
    # nvd.py
    "not-in-python": ("candidates are looked for in Java and npm packages, not in Python ones", "候选只针对 Java 和 npm 包查找，不针对 Python 包"),
    "so-many-because": ("{n} because {why}", "{n} 对，{why}"),
    "sibling-classes-not-in-jar": ("the jar lacks the classes concerned, or most of those of the module OSV names", "jar 中缺少相关的类，或 OSV 指明模块的大部分类"),
    "sibling-not-read": ("the module OSV names could not be read", "OSV 指明的模块无法读取"),
    "sibling-not-told": ("nothing tells whether the jar holds the code of the module OSV names", "无从判断 jar 中是否有 OSV 指明模块的代码"),
    "sibling-on-another-module": ("the CVE is placed on another module of the project", "该 CVE 已确定在同一项目的另一个模块中"),
    "sibling-module-undetermined": ("nothing tells which module of the project the CVE is in", "无从判断该 CVE 在项目的哪个模块中"),
    "siblings-left-out": (
        "candidates: {n} pairs for CVEs OSV attributes to another module of the project left out ({why})",
        "候选：OSV 归到同一项目另一个模块的 CVE 中，有 {n} 对 CVE 与组件没有列入（{why}）"),
    "siblings-left-out-offline": (
        "candidates: {n} pairs for CVEs OSV attributes to another module of the project left out ({why}); an online scan can tell {unread} of them",
        "候选：OSV 归到同一项目另一个模块的 CVE 中，有 {n} 对 CVE 与组件没有列入（{why}）；联网扫描可以判断其中 {unread} 对"),
    "no-components": ("no components", "没有组件"),
    # origins.py
    "not-json": ("cannot be read as JSON ({why})", "无法按 JSON 读取（原始诊断：{why}）"),
    "no-json-object": ("holds no JSON object", "内容不是 JSON 对象"),
    "listed-in": ("listed in {file}", "列在 {file} 中"),
    "sha1-matches": ("file SHA-1 matches the published artifact ({source})", "文件的 SHA-1 与已发布的构件相同（{source}）"),
    "central-index-copy": ("Maven Central index, local copy", "Maven Central 索引的本地副本"),
    "not-listed-as": ("does not list packages the way {whose} does", "列出包的方式与 {whose} 不同"),
    "not-utf-8": ("is not text in UTF-8", "不是 UTF-8 编码的文本"),
    "unfinished-merge": ("has the marks of a merge that was not finished in it", "留有未完成合并的冲突标记"),
    "not-all-listed": ("names packages that it does not list ({names}): it may have been cut short", "提到了没有列出的包（{names}）：可能被截断"),
    "entry-of-no-package": ("has an entry whose name or version is no package's", "有条目的名称或版本不符合包的写法"),
    "no-version-for": ("states no version that can be looked up for {name}", "没有写明 {name} 可供查询的版本"),
    # products.py
    "stated-of-itself": ("pom.properties of a war, or of what was unpacked", "war 或已解包内容中的 pom.properties"),
    "range-ends-before": (
        "NVD's range ends before {versions}, and no version that it names is in fewer of them in all",
        "NVD 的范围止于 {versions} 之前，而它提到的版本中，没有哪个版本总共落在更少的范围内"),
    "range-ends-with": (
        "NVD's range ends with {versions}, and which version has the fix is not said",
        "NVD 的范围止于 {versions}（含），没有说明哪个版本含有修复"),
    "range-begins-again": (
        "another of NVD's ranges begins later on the same release line, and which version has the fix is not said",
        "同一版本线上，NVD 的另一段范围从更晚的版本开始，没有说明哪个版本含有修复"),
    "nothing-on-the-line": (
        "NVD's ranges name nothing on the release line of the target, and do before and after it",
        "NVD 的范围没有提到目标所在的版本线，却提到了它之前和之后的版本"),
    "no-version-with-the-fix": ("NVD names no version that has the fix", "NVD 没有写明哪个版本含有修复"),
    # pypi.py
    "no-toml": ("reading it needs Python 3.11 or later, or the tomli package", "读取它需要 Python 3.11 或更高版本，或安装 tomli 包"),
    "ends-before-its-metadata": ("ends before its metadata: it may have been cut short", "还没有写到元数据就结束了：可能被截断"),
    "json-of-pex": (
        "holds JSON, as the lock files of Pex and Pants do, and no list of requirements",
        "内容是 JSON（Pex 和 Pants 的锁文件是这种格式），不是依赖清单"),
    "long-line": ("has a line of more than {n} characters", "有一行超过 {n} 个字符"),
    "pinned-in": ("pinned in {file}", "版本写死在 {file} 中"),
    "entry-without-a-name": ("has an entry that names no package", "有一个条目没有写明包名"),
    "no-name-and-version": ("states no name and version", "没有写全名称和版本"),
    "installed-package": ("installed package ({source})", "已安装的包（{source}）"),
    "not-toml": ("cannot be read as TOML ({why})", "无法按 TOML 读取（原始诊断：{why}）"),
    "the-standard": ("the standard", "标准写法"),
    # reachability.py
    "fixes-in-an-old-form": (
        "{n} fix commits were not read though the local fixes dataset holds them, in a form this version no longer uses, so reachability has fewer classes "
        "to look for; run `binwitness db sync fixes`",
        "本地 fixes 数据集中有 {n} 个修复提交没有读取，因为其格式已不被本版本使用，可达性分析可查找的类因此变少；请运行 `binwitness db sync fixes`"),
    "fix/advisory": ("the advisory's text", "公告正文"),
    "in-brackets": ("{names} ({what})", "{names}（{what}）"),
    "fix/left-out": ("left out as another repository's though marked as the patch: {commits}", "标注为补丁、但判断属于其他代码仓库而没有采用：{commits}"),
    "fix/dataset-marked": ("marked as the patch in the local fixes dataset", "本地 fixes 数据集标为补丁"),
    "fix/nvd-tagged": ("tagged as the patch by NVD", "NVD 标为补丁"),
    "fix/advisory-typed": ("typed as the fix by the advisory", "公告标为修复"),
    "fix/cited": ("cited, none marked as the fix", "公告引用，没有标明哪个是修复"),
    "fix/vendor-listed": ("listed as the fix on the vendor's security page", "厂商的安全页面列为修复"),
    "fix/commits": ("fix commits", "修复提交"),
    "fix/pull-request": ("pull request", "拉取请求"),
    "fix/commits-and-pull-requests": ("fix commits and pull requests", "修复提交和拉取请求"),
    "fix/dataset": ("read from the local fixes dataset", "读自本地 fixes 数据集"),
    "fix/dataset-and-github": ("read from the local fixes dataset and GitHub", "读自本地 fixes 数据集和 GitHub"),
    # scan.py
    "not-in-the-datasets": (
        "not in the local datasets or the cache; an online scan can tell whether a registry has it",
        "本地数据集和缓存中都没有；联网扫描可以判断包仓库是否有它"),
    "hash-index-missing": (
        "the Maven Central hash index is not installed; `binwitness db sync maven-hashes` installs it, and an offline scan then identifies the published "
        "ones",
        "没有安装 Maven Central 哈希索引；运行 `binwitness db sync maven-hashes` 安装后，离线扫描即可识别其中已发布的文件"),
    "hash-index-ends": (
        "the local maven-hashes dataset does not have the SHA-1 of every jar published after {date}; an online scan, or `binwitness db sync "
        "maven-hashes --full` before this one, can tell whether they are among those",
        "本地数据集 maven-hashes 中 {date} 以后发布的 jar 的 SHA-1 不全；联网扫描，或先运行 `binwitness db sync maven-hashes --full` 再扫描，可以查明其中哪些是此后发布的"),
    "nothing-it-reads": (
        "no jar, npm or Python lockfile, installed npm or Python package or JavaScript file that binwitness reads",
        "没有 binwitness 能读取的 jar、npm 或 Python 锁文件、已安装的 npm 或 Python 包或 JavaScript 文件"),
    "cache-wanted": (
        "binwitness cache wanted lists the public Maven artifacts among them, to look up on a machine that does",
        "binwitness cache wanted 会列出其中公开的 Maven 构件，以便在能够联网的机器上查询"),
    "request-not-sent": (
        "a request was not sent, for binwitness cannot tell which names are in it, and what it was for is missing here: {address}",
        "有一个请求没有发送，因为 binwitness 无法判断其中含有哪些名称，它要取得的内容因此缺失：{address}"),
    "no-vulnerabilities-asked-for": ("the vulnerability lookup was turned off (--no-vulns)", "漏洞查询已被关闭（--no-vulns）"),
    "candidates-need-nvd": (
        "candidates come from the local nvd dataset and the OSV dataset of each ecosystem, and the nvd dataset is not installed (binwitness db sync nvd "
        "vulns)",
        "候选来自本地的 nvd 数据集和各生态的 OSV 数据集，而 nvd 数据集没有安装（binwitness db sync nvd vulns）"),
    "not-from-the-registry": (
        "{n} {kind} packages do not come from the registry but from a repository, or from an archive whose version is not stated ({names}; in {files}): "
        "advisories cannot be matched to them, so they are not in this result",
        "{n} 个 {kind} 包不是来自包仓库，而是来自代码仓库或没有写明版本的归档（{names}；位于 {files}）：无法与公告对应，因此不在本结果内"),
    "named-by-a-properties-file": ("named by one of the jar's pom.properties", "由该 jar 的某个 pom.properties 指明"),
    "beside-another-version": ("{package} beside {others}", "{package} 与 {others}"),
    "merged-twice": (
        "{n} libraries were merged into a jar in more than one version ({names}; in {places}): the one whose files are last in the jar, which Java loads, "
        "is in this result, and the other is not looked up, though classes that only it has are still there",
        "有 {n} 个库，各有不止一个版本合并进同一个 jar（{names}；位于 {places}）：每个库在本结果中只有文件在 jar 中排在最后的版本，Java 加载的是它；"
        "其余版本没有查询，但只有那些版本才有的类仍在其中"),
    "version-lists-not-read": (
        "the public lists of the versions of {n} package(s) could not be read: public services are not told which version is in use, and OSV was asked by "
        "the name alone ({why})",
        "无法读取 {n} 个包的公开版本列表：在用的版本没有告知公共服务，向 OSV 只按名称查询（{why}）"),
    "python-requirements-not-read": (
        "what {n} Python packages require could not be read from PyPI, so what brings in the vulnerable ones, and what the requirements files leave out, "
        "may be incomplete: {why}",
        "无法从 PyPI 读取 {n} 个 Python 包的依赖要求，因此有漏洞的包由谁带入、requirements 文件遗漏了什么，这两项可能不完整：{why}"),
    "jars-not-identified-offline": ("{n} jars not identified offline: {why}", "离线时有 {n} 个 jar 没有识别出来：{why}"),
    "osv-versions-not-read": (
        "OSV: records whose affected versions cannot be read for {n} package(s), whose vulnerabilities are not all checked",
        "OSV：{n} 个包有受影响版本无法读取的记录，这些包的漏洞没有全部核对"),
    "osv-records-without-an-id": (
        "OSV: records without an id for {n} package(s), whose vulnerabilities are not all shown",
        "OSV：{n} 个包有缺少编号的记录，这些包的漏洞没有全部列出"),
    "no-exact-version": (
        "{n} requirements state no exact version ({files}): which one is installed is not known from them, so they are looked up only if another file of "
        "the project states the versions",
        "{n} 条依赖要求没有写明确切版本（{files}）：由此无法得知实际安装的版本，只有项目的其他文件写明版本时才会查询"),
    "takes-in": ("{at} takes in {wanted}", "{at} 引用了 {wanted}"),
    "requirements-files-not-read": (
        "requirements files not read, because they are not in the inputs, are no lists of requirements, or are too many or too large: {files}",
        "没有读取的 requirements 文件（不在扫描对象中、不是依赖清单，或者数量过多、文件过大）：{files}"),
    "of-the-distribution": (
        "{n} Python packages of the Linux distribution not reported ({places}): it patches them without changing the version advisories go by, so its own "
        "security tracker is what covers them",
        "{n} 个属于 Linux 发行版的 Python 包没有列出（{places}）：发行版修补它们时不改动公告所依据的版本号，应以发行版自己的安全公告为准"),
    "sha1-of-a-republication-by-packages": (
        "file SHA-1 matches {other} in the Maven Central index (local copy), a one-off republication; the groupId is the one the jar's packages are in, "
        "which published earlier versions and has no file under this one",
        "文件的 SHA-1 与 Maven Central 索引（本地副本）中的 {other} 相同，但那是一次性的重新发布；groupId 取该 jar 的包名所属的那一个，它发布过更早的版本，"
        "这个版本则没有文件"),
    "checksum-of-an-artifact": (
        "file SHA-1 equals the checksum {where} publishes for the artifact {found_by}",
        "文件的 SHA-1 与 {where} 公布的构件校验值相同，该构件{found_by}"),
    "entries-of-an-artifact": (
        "every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and size of what {where} publishes for the artifact "
        "{found_by}",
        "除清单、索引、签名和 Maven 构建元数据外，每个条目的 CRC-32 和大小都与 {where} 发布的构件相同，该构件{found_by}"),
    "listed-for-a-class": ("Maven Central lists for class {class_name}", "由 Maven Central 按类 {class_name} 列出"),
    "named-by-the-jar": ("named by the jar's file name or manifest", "由该 jar 的文件名或清单指明"),
    "application-not-looked-up": (
        "{where}: could not be looked up by its SHA-1, which would tell whether it is published: {why}",
        "{where}：无法按 SHA-1 查询，因而不能判断它是否已发布：{why}"),
    "nothing-but-what-a-war-states": (
        "nothing to identify but what a war, or one that was unpacked, states of itself: the inputs hold {nothing}",
        "除 war 或已解包的 war 自述的信息外，没有可识别的内容：扫描对象中{nothing}"),
    "nothing-to-identify": ("nothing to identify: the inputs hold {nothing}", "没有可识别的内容：扫描对象中{nothing}"),
    "nothing-in-some-inputs": (
        "nothing to identify in {n} of the inputs ({names}): they hold {nothing}",
        ("有一个扫描对象没有可识别的内容（{names}）：其中{nothing}", "有 {n} 个扫描对象没有可识别的内容（{names}）：其中{nothing}")),
    "licenses-unknown-carried": (
        "license unknown for {n} components: the registry's answer is not in the cache, and this scan does not go online ({carried})",
        "{n} 个组件的许可证未知：缓存中没有包仓库的答复，而本次扫描不联网（{carried}）"),
    "licenses-unknown": (
        "license unknown for {n} components: the registry's answer is not in the cache, and this scan does not go online",
        "{n} 个组件的许可证未知：缓存中没有包仓库的答复，而本次扫描不联网"),
    "sha1-of-a-republication": (
        "file SHA-1 matches {other} in the Maven Central index (local copy), which republishes it; the index records one coordinate per file, so the "
        "coordinates come from the jar's {named_by}",
        "文件的 SHA-1 与 Maven Central 索引（本地副本）中的 {other} 相同，后者是对它的重新发布；索引中每个文件只记一个坐标，因此坐标取自该 jar 的{named_by}"),
    "checksum-of-its-coordinates": (
        "file SHA-1 equals the checksum {where} publishes for the jar's own declared coordinates",
        "文件的 SHA-1 与 {where} 为该 jar 自己声明的坐标公布的校验值相同"),
    "entries-of-its-coordinates": (
        "the jar's own pom.properties; every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and size of the artifact "
        "{where} publishes",
        "依据该 jar 自带的 pom.properties；除清单、索引、签名和 Maven 构建元数据外，每个条目的 CRC-32 和大小都与 {where} 发布的构件相同"),
    "its-own-properties": ("the jar's own META-INF/maven pom.properties", "依据该 jar 自带的 META-INF/maven pom.properties"),
    "listed-for-a-class-in-other-releases": (
        "Maven Central lists for class {class_name} in other releases",
        "由 Maven Central 按类 {class_name} 在其他版本中列出"),
    "license-lookup-failed": ("license lookup failed for {purl}: {why}", "{purl} 的许可证查询失败：{why}"),
    "dependencies-not-read": (
        "dependencies not known for {n} jars: the published POM could not be read ({coordinate}: {why})",
        "{n} 个 jar 的依赖不清楚：无法读取已发布的 POM（{coordinate}：{why}）"),
    "parents-not-read": (
        "the dependencies that only a parent POM declares are not known for {n} jars or merged libraries: a published POM could not be read ({coordinate}: "
        "{why})",
        "{n} 个 jar 或被合并的库中只由父 POM 声明的依赖不清楚：无法读取已发布的 POM（{coordinate}：{why}）"),
    "dependencies-not-in-the-cache": (
        "dependencies not known for {n} jars without a pom.xml of their own: the published POM is not in the cache, and this scan does not go online "
        "({carried})",
        "{n} 个自身不带 pom.xml 的 jar 依赖不清楚：缓存中没有已发布的 POM，而本次扫描不联网（{carried}）"),
    "parents-not-in-the-cache": (
        "the dependencies that only a parent POM declares are not known for {n} jars or merged libraries: a published POM is not in the cache, and this "
        "scan does not go online ({carried})",
        "{n} 个 jar 或被合并的库中只由父 POM 声明的依赖不清楚：缓存中没有已发布的 POM，而本次扫描不联网（{carried}）"),
    "no-entries": ("it has no entries", "其中没有任何条目"),
    "kev-unavailable": ("CISA KEV catalog unavailable: {why}", "CISA KEV 目录无法取得：{why}"),
    "entries-of-a-copy": (
        "every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and size of {file} in the same delivery, identified as "
        "the published artifact",
        "除清单、索引、签名和 Maven 构建元数据外，每个条目的 CRC-32 和大小都与同一交付物中的 {file} 相同，后者已识别为已发布的构件"),
    "not-a-zip": ("not a readable zip archive (truncated, damaged or not a jar at all)", "不是可读取的 zip 归档（被截断、已损坏，或根本不是 jar）"),
    "properties-of-a-shaded-library": ("pom.properties of a library shaded into another jar", "被合并进另一个 jar 的库的 pom.properties"),
    "module-list": ("module list of an all-in-one artifact (io.netty.versions.properties)", "合集构件的模块清单（io.netty.versions.properties）"),
    "trace-in-a-jar": ("version number that the library left in {entry}, merged into another jar", "该库残留在 {entry} 中的版本号，它已被合并进另一个 jar"),
    "script-name-not-sure": (
        "script lookup failed, so {name} may be another package's name for {files}: {why}",
        "脚本查询失败，因此 {name} 可能是另一个包，而不是 {files} 真正所属的包：{why}"),
    "script-lookup-failed": ("script lookup failed: {why}", "脚本查询失败：{why}"),
    "trace-in-a-script": ("version number that the library left in a script that holds it", "该库残留在含有它的脚本中的版本号"),
    "lookups-not-in-the-cache": ("offline: {n} lookups were not in the cache ({hosts})", "离线：有 {n} 项查询在缓存中没有结果（{hosts}）"),
    "unreadable-entries": ("{where}: unreadable entries: {entries}", "{where}：无法读取的条目及原始诊断：{entries}"),
    "no-packages-read": ("no packages could be read from this lockfile", "没有从这个锁文件中读出任何包"),
    "registry-lookup-failed": ("registry lookup failed: {why}", "包仓库查询失败：{why}"),
    "unknown-file-like-several": (
        "no registry has this file; its entries are those of jars identified as different components, listed in same_content_as",
        "没有包仓库收录这个文件；它的条目与几个被识别为不同组件的 jar 相同，列在 same_content_as 中"),
    "unknown-file-with-a-library": (
        "no registry has this file; its only pom.properties belongs to a library shaded into it",
        "没有包仓库收录这个文件；它唯一的 pom.properties 属于合并在其中的库"),
    "unknown-file-without-code": (
        "no registry has this file, and it holds no code, only a manifest and license or notice files (an empty starter)",
        "没有包仓库收录这个文件，其中也没有代码，只有清单和许可证或声明文件（空的 starter）"),
    "unknown-file": ("no registry has this file and the jar declares no Maven coordinates", "没有包仓库收录这个文件，该 jar 也没有声明 Maven 坐标"),
    "no-coordinates": ("{where}: states no groupId, artifactId and version", "{where}：没有写全 groupId、artifactId 和版本"),
    # staticjs.py
    "npm-identical": ("byte-identical to a file of the npm release (jsDelivr)", "与 npm 发布版中的文件逐字节相同（jsDelivr）"),
    "npm-identical-but-line-ends": (
        "identical to a file of the npm release but for its line ends (jsDelivr)",
        "除行尾符外与 npm 发布版中的文件相同（jsDelivr）"),
    "version-of-a-lockfile": ("the version is the one a lockfile or package.json declares", "版本取自锁文件或 package.json 的声明"),
    "banner": ("the library and its version are from the banner comment", "库名和版本取自文件开头的注释"),
    "not-on-npm": ("npm has no such version", "npm 上没有这个版本"),
    "differs-from-the-release": ("the file differs from the release", "该文件与发布版中的不同"),
    "npm-index-but-line-ends": ("jsDelivr file-hash index, which has it with other line ends", "jsDelivr 的文件哈希索引，其中的文件行尾符不同"),
    "npm-index": ("jsDelivr file-hash index", "jsDelivr 的文件哈希索引"),
    "release-not-listed": ("the npm registry does not list the release the hash index names", "npm registry 没有列出哈希索引给出的那个版本"),
    "neighbours-have-it": ("releases next to each other hold this exact file", "相邻的几个版本都含有这个完全相同的文件"),
    "neighbour-too-large": (
        "a release next to it may hold this exact file: it is too large for its files to be listed",
        "相邻的版本可能也含有这个完全相同的文件：该版本过大，无法列出其中的文件"),
    "differs-from-its-name": ("the file differs from the one of that name in the release", "该文件与发布版中的同名文件不同"),
    "neighbours-differ": ("the neighbouring releases hold a different file", "相邻版本中的文件与它不同"),
    "npm-also-has": (
        "npm also has a package called {other}, and nothing at the place says {name}",
        "npm 上另有一个名为 {other} 的包，而所在位置没有任何内容提到 {name}"),
    "has-the-same-file": ("{package} has the same file ({file})", "{package} 含有相同的文件（{file}）"),
    "banner-of-a-part": (
        "the library and its version are from the banner comment, which names a part of it",
        "库名和版本取自文件开头的注释，而注释写的是该库的一部分"),
    "holds-more": ("the script holds more than that library", "该脚本中除这个库外还有其他内容"),
    "same-number-in-the-code": ("the number in the code is the same", "代码中的版本号与此相同"),
    # uncovered.py
    "packages-of": ("{n} {ecosystem} packages", "{n} 个 {ecosystem} 包"),
    "packages-not-found": (
        "{ecosystem} packages asked for and not found: {listed}. They are not in this result, or not in a version that the project accepts: the lock file "
        "may be older than what the project asks for, or {why}",
        "项目需要而没有找到的 {ecosystem} 包：{listed}。它们不在本结果内，或者不是项目所接受的版本：锁文件可能比项目的要求旧，或者{why}"),
    "without-metadata-in": ("{packages} without metadata in {folders}: {names}", "{folders} 中没有元数据的{packages}：{names}"),
    "other-projects": (
        "{ecosystem} dependency files found ({listed}): binwitness reads Java, npm and Python packages only, so {ecosystem} dependencies are not in this "
        "result",
        "发现 {ecosystem} 的依赖文件（{listed}）：binwitness 只读取 Java、npm 和 Python 的包，因此 {ecosystem} 的依赖不在本结果内"),
    "packed-into-scripts": ("they were packed into its scripts", "它们已被打包进项目的脚本"),
    "wheel-without-what-it-requires": (
        "a wheel came without what it requires, or a requirements file names only what the project itself uses and not what that brings in",
        "wheel 没有附带它所要求的包，或者 requirements 文件只写了项目自身使用的包，没有写这些包又会带入什么"),
    "java-projects": (
        "Java projects found ({listed}) without the libraries they ask for: binwitness reads the jars that a build puts together, not what a pom.xml or "
        "build.gradle asks for, so these dependencies are not in this result; build the project (`mvn package`, `gradle build`) and scan the war or the "
        "jar with its libraries in it, or the folder the libraries are copied to (`mvn dependency:copy-dependencies`)",
        "发现 Java 项目（{listed}），但没有它们所需的库：binwitness 读取的是构建汇集的 jar，不读取 pom.xml 或 build.gradle 中要求的内容，"
        "因此这些依赖不在本结果内；请先构建项目（`mvn package`、`gradle build`），再扫描含有依赖库的 war 或 jar，或扫描依赖库复制到的文件夹（`mvn "
        "dependency:copy-dependencies`）"),
    "java-source-only": (
        "Java source code found ({listed}) without a build file, and none of its own classes among those scanned. It imports packages that are not "
        "there either: {names}. The libraries that have these, their versions and their vulnerabilities are not in this result; scan the war or the jar "
        "that is built from it, with its libraries in it. Where the build renames packages, the classes can be there under other names",
        "发现 Java 源代码（{listed}），没有构建文件，它自己的类未在已扫描的类中匹配。它导入的以下包同样未在已扫描的类中匹配：{names}。"
        "提供这些包的库及其版本和漏洞都不在本结果内；请扫描由它构建出来的、含有依赖库的 war 或 jar。如果构建时改过包名，这些类可能以别的名字存在"),
    "npm-source-only": (
        "front-end source code found ({listed}) without a package.json, a lock file or installed packages. It imports packages, and nothing beside it "
        "states their versions: {names}. Which versions it is built with is not known, nor what vulnerabilities these have; scan the source with its "
        "package.json and the lock file that it is built with",
        "发现前端源代码（{listed}），没有 package.json、锁文件或已安装的包。它导入了以下包，旁边没有任何内容写明它们的版本：{names}。"
        "构建时用的是哪个版本、有哪些漏洞，无从得知；请连同 package.json 和构建所用的锁文件一起扫描"),
    "npm-projects": (
        "package.json files found ({listed}) without a lock file or installed packages: binwitness reads the versions from package-lock.json, yarn.lock, "
        "pnpm-lock.yaml or node_modules, so these dependencies are not in this result; scan the project with the lock file it is built with (`npm install "
        "--package-lock-only` writes one)",
        "发现 package.json 文件（{listed}），但没有锁文件或已安装的包：binwitness 从 package-lock.json、yarn.lock、pnpm-lock.yaml 或 node_modules "
        "读取版本，因此这些依赖不在本结果内；请连同构建所用的锁文件一起扫描（`npm install --package-lock-only` 可以生成）"),
    "python-projects": (
        "Python dependency files found ({listed}): they state no installed versions, which binwitness reads from lock files, pinned requirements and "
        "installed packages, so what they ask for is not all in this result",
        "发现 Python 依赖文件（{listed}），其中没有写明已安装的版本：binwitness 从锁文件、写死版本的 requirements 和已安装的包读取版本，"
        "因此它们要求的内容没有全部列入本结果"),
    "asks-for": ("{at} asks for {names}", "{at} 需要 {names}"),
    "more-files": ("and {n} more files", "以及另外 {n} 个文件"),
    "packages-without-metadata": (
        "{packages}. Installers leave a .dist-info or .egg-info beside each package, and without it nothing states which one it is and in which version, "
        "so these are not looked up; scan the lock file or the requirements file that they were installed from as well. One of them may be the "
        "application's own",
        "{packages}。安装程序会在每个包旁边留下 .dist-info 或 .egg-info，没有它就无从得知是哪个包、哪个版本，因此没有查询；请同时扫描安装时所用的锁文件或 "
        "requirements 文件。其中也可能有应用自己的包"),
    # upgrades.py
    "the-project-itself": ("the project itself", "项目自身"),
    "resolutions-of-the-project": ("the project's resolutions", "项目的 resolutions"),
    "overrides-of-the-project": ("the project's overrides", "项目的 overrides"),
    "best-of-all-members": (
        "The best version that all of them share is {target}, with {n} findings left",
        "全体成员共有的最好版本是 {target}，还剩 {n} 条"),
    "not-in-the-index": (
        "the fixed versions named by the advisories ({versions}) are not in the local hash index (as of {as_of}); an online lookup can tell whether they "
        "are published",
        "公告写明的修复版本（{versions}）不在本地哈希索引中（索引截至 {as_of}）；联网查询可以判断它是否已发布"),
    "requires": ("{by} ({range})", "{by}（{range}）"),
    "none-for-all-members": ("No version that all of them share is better than the one in use", "全体成员共有的版本中，没有比在用版本更好的"),
    "requires-when": ("{by} ({range} when {when})", "{by}（{range}，条件为 {when}）"),
    "license-of-each": (
        "{packages} {target} {declared} ({family}) against {in_use} {in_use_declared} ({in_use_family})",
        "{packages} {target} 为 {declared}（{family}），在用的 {in_use} 为 {in_use_declared}（{in_use_family}）"),
    "of-each": ("{name}: {what}", "{name}：{what}"),
    "ranges-not-read": (
        "none of the package's OSV records reads as covering this version, although OSV reports {ids} for it",
        "OSV 针对这个版本给出了 {ids}，但该包的 OSV 记录中没有一条读得出覆盖这个版本"),
    "no-version-list": ("no version list for {packages}", "{packages} 没有版本列表"),
    "ranges-of-a-family-not-read": (
        "none of the members' OSV records reads as covering this version, although OSV reports {ids} for it",
        "OSV 针对这个版本给出了 {ids}，但各成员的 OSV 记录中没有一条读得出覆盖这个版本"),
    "change-it-in": ("change the version in {file}", "请在 {file} 中修改版本"),
    "not-on-pypi": ("not on PyPI", "PyPI 上没有"),
    "pypi-no-list": ("PyPI: the answer is not a version list", "PyPI：答复不是版本列表"),
    "no-maven-metadata": ("no repository publishes a version list (maven-metadata.xml) for it", "没有仓库为它发布版本列表（maven-metadata.xml）"),
    "the-pom-of": ("the POM of {name} {version}", "{name} {version} 的 POM"),
    "no-upgrade-advice": ("upgrade advice for {purl}: {reason}", "{purl} 的升级建议：{reason}"),
    "pypi-list-not-in-the-cache": ("PyPI's version list is not in the cache (offline)", "缓存中没有 PyPI 的版本列表（离线）"),
    "pypi-failed": ("PyPI: {error}", "PyPI：{error}"),
    "not-in-npm": ("not in the npm registry", "npm registry 中没有"),
    "npm-no-list": ("npm registry: the answer is not a version list", "npm registry：答复不是版本列表"),
    "maven-metadata-failed": ("maven-metadata.xml: {reason}", "maven-metadata.xml：{reason}"),
    "and-more": ("and {n} more", "另有 {n} 个"),
    "npm-list-not-in-the-cache": ("the npm registry's version list is not in the cache (offline)", "缓存中没有 npm registry 的版本列表（离线）"),
    "npm-failed": ("npm registry: {error}", "npm registry：{error}"),
    "advisories-not-read": ("OSV advisories of the package: {reason}", "该包的 OSV 公告：{reason}"),
    "only-of-another-coordinate": ("every finding comes from another coordinate of the same file", "所有发现都来自同一文件的另一个坐标"),
    "whether-it-moved": ("could not determine whether the artifact moved: {reason}", "无法判断该构件的坐标是否已迁移：{reason}"),
    "where-it-moved": ("{name}, where it moved: {reason}", "迁移后的坐标 {name}：{reason}"),
    "embedded-in-host": (
        "bundled inside {hosts}: the change has to come from a release of the host, and the host's newer releases may bundle a different version; check "
        "what they bundle. An upgrade of the host does not by itself fix what is inside: scan the release that you take",
        "打包在 {hosts} 中：改动要由宿主构件的新版本带来，而它的新版本可能打包了不同的版本，请核对其中打包的内容。升级宿主构件本身并不等于修复了其中的"
        "组件：请扫描所选用的版本"),
    "merged-into-a-build": (
        "merged into {hosts}, of which no published release is known. Where that is your own application, change the version in its build; no release of "
        "anybody else has to be waited for. Where it is not, it takes whoever builds it",
        "合并进了 {hosts}，而后者没有查到已发布的版本。如果它是自有应用，请在其构建中修改版本，不必等待他方发版；如果不是，则需由构建它的一方处理"),
    "modified-jar": (
        "the delivered jar differs from the published one and may carry local changes that the published version lacks",
        "交付的 jar 与已发布的不同，可能带有已发布版本所没有的本地改动"),
    "coordinates-unverified": (
        "the coordinates come from the jar's own metadata, not from a registry match; confirm them before relying on this advice",
        "坐标取自 jar 自带的元数据，没有与包仓库匹配；采用本建议前请先确认"),
    "known-by-a-trace": (
        "known only by a version number that the library left in what it was merged or packed into, which does not say how much of it is there; look there "
        "before relying on this advice",
        "只凭该库在合并或打包它的文件中残留的版本号识别，不能说明其中还有多少内容；采用本建议前请先查看该文件"),
    "via-alias": (
        "some advisories name another coordinate this file is published under ({via}); their fixed versions are listed separately and are not used as the "
        "target",
        "部分公告写的是这个文件发布时所用的另一个坐标（{via}）；其修复版本单独列出，没有用作目标版本"),
    "prerelease-only": ("a pre-release ({version}) leaves out more advisories than any final release", "预发布版 {version} 比任何正式版都能避开更多公告"),
    "held-by-range": (
        "{target} is outside the range declared by {requirers}: change the range where it is the project's own, else upgrade what requires it, or pin "
        "{target} with overrides (npm, pnpm) or resolutions (yarn)",
        "{target} 不在 {requirers} 所声明的范围内：如果是项目自己的要求，请修改该范围；否则请升级要求它的包，或用 overrides（npm、pnpm）或 resolutions（"
        "yarn）固定为 {target}"),
    "within-ranges": (
        "{target} is within the range of everything that requires it: updating the lock file is enough (npm update {package}, yarn up -R {package})",
        "{target} 在所有要求它的包所接受的范围内：更新锁文件即可（npm update {package}、yarn up -R {package}）"),
    "dev-dependency": ("marked as a development dependency in the lockfile; it may not ship with the product", "锁文件中标为开发依赖，可能并不随产品交付"),
    "flavor-choice": (
        "the target is a variant build ({variants}) and the version in use is not; variants differ in platform or features, so check which one fits",
        "目标版本是变体构建（{variants}），而在用的版本不是；各变体适用的平台或功能不同，请确认哪一个适用"),
    "flavor-dropped": ("the target is not a {variant} build like the version in use", "在用的版本是 {variant} 构建，而目标版本不是"),
    "compatibility-not-assessed": (
        "the target is on a later major line: API changes, renamed packages (javax to jakarta) and a newer minimum runtime are not assessed",
        "目标版本在更高的主版本线上：接口改动、包名变更（javax 改为 jakarta）以及对运行环境版本的更高要求，均未评估"),
    "line-not-named": (
        "nothing says that {target} has the fix for {ids}: releases before and after the {line} line are named as affected and none on it, as of a line "
        "that is no longer maintained; counted as remaining",
        "没有依据说明 {target} 含有 {ids} 的修复：公告写明 {line} 之前和之后的版本受影响，却没有提到这条版本线，已停止维护的版本线会有这种情况；"
        "这些发现按仍然存在计"),
    "range-unreadable": (
        "OSV reports {ids} for this version, but binwitness cannot evaluate their version ranges; they are counted as remaining in every candidate",
        "OSV 针对这个版本给出了 {ids}，但 binwitness 无法判读其版本范围；对每个候选版本都按仍然存在计"),
    "local-version-list": (
        "versions as of the local hash index ({as_of}); later releases are not in it",
        "版本列表截至本地哈希索引的日期（{as_of}），不含此后发布的版本"),
    "relocated": (
        "{moved_by} relocates the artifact to {package}: later releases are published there",
        "{moved_by} 把该构件的坐标迁移到 {package}：此后的版本发布在新坐标下"),
    "relocation-unchecked": ("could not verify upgrade options at new coordinates: {reason}", "无法核对新坐标下的升级选择：{reason}"),
    "advisories-unread": ("{reason}; the advice rests on the scan's own findings", "{reason}；本建议只依据本次扫描自身的发现"),
    "license-changes": (
        "the target is licensed differently: {changes}; read the new terms before upgrading",
        "目标版本的许可证不同：{changes}；升级前请阅读新的条款"),
    "fixed-elsewhere": (
        "the advisories of what remains name a fixed version of other coordinates: {packages}. Their interface may be a different one. They are not the "
        "target: neither that these versions are published nor that they can take the place of this one was checked",
        "对于仍然存在的发现，公告写明了以下其他坐标的修复版本：{packages}。其他坐标的接口可能不同。它们不是目标版本：这些版本是否发布过、能否代替这个组件，"
        "都没有核对"),
    "left-behind": (
        "the other artifacts of {family} go to {target}, and this one is not published there: its last release is {last}. See whether what it does went "
        "into another of them, and whether it can stay beside them",
        "{family} 的其他构件升至 {target}，而这个构件没有发布过该版本：它最后发布的版本是 {last}。请查看它的功能是否并入了其他构件，以及它能否与它们并存"),
    "without-some-members": (
        "{members} cannot go there: no release of it is as late as {target}. {together}",
        "{members} 不能升至该版本：已发布的版本都早于 {target}。{together}"),
    "family-ends": (
        "some members are not published at later versions ({members}; the latest of the others is {latest}), so a version they all share is no later than "
        "their last release",
        "部分成员没有发布过更晚的版本（{members}；其余成员的最新版本是 {latest}），因此全体成员共有的版本不会晚于它们最后发布的版本"),
    "held-by-range/python": (
        "{target} is outside the range declared by {requirers}: change the range where it is the project's own, else upgrade what requires it; uv and pdm "
        "can also be told to install {target} all the same (override-dependencies, resolution.overrides)",
        "{target} 不在 {requirers} 所声明的范围内：如果是项目自己的要求，请修改该范围；否则请升级要求它的包；uv 和 pdm 也可以指定仍然安装 {target}（"
        "override-dependencies、resolution.overrides）"),
    "within-ranges/python": (
        "{target} is within the range of everything that requires it, so it can be updated alone: {how}",
        "{target} 在所有要求它的包所接受的范围内，因此可以单独更新：{how}"),
    "compatibility-not-assessed/below-one": (
        "the target is on a later 0.y line, and below 1.0 a new minor release may change the API: such changes, renamed packages and a newer minimum "
        "runtime are not assessed",
        "目标版本在更高的 0.y 版本线上，而在 1.0 以下，新的次版本可能改动接口：此类改动、包名变更以及对运行环境版本的更高要求，均未评估"),
    # vulns.py
    "no-record-or-id": ("one is not a record, or has no id that can be read", "其中有一条不是记录，或者没有可读取的编号"),
    "versions-not-readable": ("one lists the versions it affects in a form that cannot be read", "其中有一条列出受影响版本的格式无法读取"),
    "osv-later-pages": ("OSV {package} (later pages): {why}", "OSV {package}（后续页）：{why}"),
    "osv-name-not-checked": ("OSV: vulnerabilities of {package} not checked: {why}", "OSV：{package} 的漏洞没有核对：{why}"),
    "osv-record-not-read": ("OSV record {id}: {why}", "OSV 记录 {id}：{why}"),
    "osv-not-checked": ("OSV: vulnerabilities of {n} packages not checked: {why}", "OSV：{n} 个包的漏洞没有核对：{why}"),
    "osv-no-record": ("OSV {package}: the answer for it is not a record", "OSV {package}：对它的答复不是记录"),
    "osv-without-an-id": ("OSV {package}: {n} vulnerabilities listed without an id that can be read", "OSV {package}：列出的 {n} 个漏洞没有可读取的编号"),
    "osv-record-not-found": ("OSV record {id}: listed for a package but not found", "OSV 记录 {id}：包的列表中有它，但没有找到"),
    "osv-record-outdated": (
        "OSV record {id}: changed on {changed}, and the cache has it as of {held}, before that (offline)",
        "OSV 记录 {id}：在 {changed} 有改动，而缓存中的是此前 {held} 的版本（离线）"),
    # licenses.py
    "license/source-available": ("source-available", "源码可得"),
    "license/strong-copyleft": ("strong-copyleft", "强 copyleft"),
    "license/copyleft-with-exception": ("copyleft-with-exception", "带例外条款的 copyleft"),
    "license/weak-copyleft": ("weak-copyleft", "弱 copyleft"),
    "license/permissive": ("permissive", "宽松"),
    "license/unknown": ("unknown", "类别未知"),
}

CHINESE = Language("zh-CN", TEXTS, BY_CODE)
