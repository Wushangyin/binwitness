# 可达性

[README](../../README.zh-CN.md) · [English](../reachability.md) · **简体中文**

一条发现说明交付的版本受影响。缺陷能否被利用，要依次看四层：

1. 组件在不在；
2. 有缺陷的代码会不会被调用；
3. 攻击者的输入能否到达这段代码；
4. 权限、配置和环境是否满足缺陷的条件。

对 Java，binwitness 回答第二层，粒度到类，并把答案标注在每条发现上。其他三层不做判断。不因标注删除、降级任何发现，也不从计数里扣除：它是给审查者的证据，不是过滤器。

## 三种答案

每一对「发现 + 它影响的组件」得到三种答案之一，写在 `reachability.finding`：

### `potential_path`

从应用的代码出发，有一条类链通到修复改动的类或公告点名的类。每一步注明是字节码确认的，还是按名称或框架规则推断的；`evidence` 取最弱一步的证据，起点也算在内。

类链在 `chain`，起点在 `entry`（只因某个文件或规则才算入口的，带 `inferred_from`），搜索的是哪个应用在 `application`，到达的目标在 `reached`。这个列表有长度上限：总数见 `reached_total`；前后两次扫描到达的目标及其证据是否相同，可以比较 `reached_digest`。

链从应用自己的、与目标同名的类出发时带 `same_name`：运行时加载的是哪一份不确定，这样的答案最高只到 `name_rule`。

### `no_path_found`

在分析范围内没找到类链。**这不代表缺陷不可利用**：分析看不到[下面列出的那些情形](#搜索不跟踪的情形)。

`searched` 给出搜索从多少个应用、多少个入口类出发、到达了多少个类。

有 `if_created` 时，它给出假如分析之外的东西（按配置行事的框架、反序列化器）创建了分析到的代码都没有创建的某个类时会有的那条链：目标 `target`、必须创建的类 `assumes`（按链上每一次动态分派依次列一组，每组创建其中之一，各组都要满足）、链的起点 `entry`（`inferred_from` 同上）、应用 `application` 和类链 `chain`。

`serializable_targets` 列出实现了 `Serializable`、并且它本身或它的某个子类可以实例化的目标：攻击者的序列化流不经任何调用路径就能造出一个。这只是从类型看出的提示：应用是否反序列化攻击者可控的数据，不作判断。

有的修复提交没读到时带 `fix_incomplete`：只有这些提交改动的类不在目标里。

### `not_analysed`

没有搜索，`reason_code` 写明原因：

- `not_java`：组件不是 Java
- `no_application_code`：组件所在的应用里没有应用代码
- `application_unreadable`：应用里有应用代码，但一个类文件也读不了
- `classes_unknown`：没读到组件的类
- `no_target`：修复和公告都没点名它含有的类。`no_target_because` 写明是哪种情况：
  - `nothing_cited`：没有引用该项目的任何修复提交或拉取请求
  - `not_read`：引用了，但没能读到；联网扫描或同步 `fixes` 数据集后可能就有
  - `not_in_component`：修复改动的类不在这个组件里，例如在同一项目的另一个模块里
  - `no_main_class`：在已知放主代码的目录（`src/main/java` 及其同类，或仓库顶层的 `java`）里，修复没有改动原有的类：只改了测试、资源文件、新增的类、其他语言的代码，或者类放在项目自定的目录里，例如 Apache Ivy 的 `src/java`
- `constants_only`：修复或公告点名的类全部只含编译期常量，编译器会把常量复制进调用方
- `target_shadowed`：每个目标在应用的类目录里都有同名的类，加载的是那个类而不是组件里的
- `turned_off`：选项关闭。加了 `--no-reachability` 时每一对 Java 的仍给出这个答案，免得把「没有标注」读成「不可达」

### 答案依据什么

每个答案都带 `judged`，写明它判断了什么：应用的类能否调用到发现涉及的类；不判断攻击者的输入能否到达，也不判断权限、配置和环境。`not_analysed` 什么都没判断。

一个组件出现在几个应用里（两个 war）时，取其中最强的答案，`applications` 分别列出有路径的、没路径的，以及没有搜索的应用和原因（`not_searched`；应用自己的类遮住了它含有的每个目标时是 `target_shadowed`）。

组件含有、但被应用自己的同名类遮住的目标列在 `shadowed_targets`；简述里写明搜索了几个目标。`no_path_found` 的组件还在别的应用里、而那个应用因为类文件读不了或自己的类遮住了目标而没有搜索时，简述里会写明。

## 怎样搜索

搜索用标准库的解析器读交付物里的每个类文件，什么都不加载、不运行。

### 应用

应用各自单独搜索：每个 war、每个 Spring Boot jar，以及两者之外的部分。一个 war 的类，不论放在 war 的哪个目录，都调用不到另一个 war 的类。

war 还看得到交付物里不在任何 war 或 Spring Boot jar 里的 jar（EAR 的 `lib/`、随附的服务器库），因为它的类加载器的父加载器可能装着它们，但看不到 jar 之外的散类文件；Spring Boot jar 只看得到自己的。

应用的类加载器先加载类目录（`WEB-INF/classes`、`BOOT-INF/classes`），后加载 jar，所以 jar 里与类目录同名的类不计入；共享 jar 里的那份保留，因为父加载器可能先加载它。

同名类剩下几份且内容不同时，不确定加载的是哪一份：只有其中几份才有的一步记为 `name_rule`，并注明是哪一份。jar 在 `META-INF/versions/` 下放的同一个类的各版本也算几份，因为加载哪一份取决于应用跑在哪个 Java 上。版本目录和基础目录中的 `META-INF/services` 文件列出的服务提供者合并计算。

### 入口

入口是应用自己的类，各注明种类（Spring 请求映射、JAX-RS 资源、servlet、Web 服务、RPC 服务、`main` 方法、应用类）：

- 所有 jar 之外的类（`WEB-INF/classes`、`BOOT-INF/classes`）
- 打包应用的类目录（`BOOT-INF/classes`、`WEB-INF/classes`；归档根目录的 Spring Boot 加载器即使在清单中点名也不算入口）
- 不属于任何已发布库的非打包 jar（自有的；或不在某个已发布的 jar 里面、且未识别或声明的坐标在哪个发布仓库都没有的，包括 `SNAPSHOT` 版本）里的类，shade 进去的库除外。离线时由 `maven-hashes` 数据集判断这个版本有没有人发布过，只管文件名以 `.jar` 结尾的；没装它时，或文件是别的扩展名（`.nar`），声明了坐标的一律当作库，从它出发的路径会漏掉：装上它，或用 `--first-party-group` 指明哪些是自己的。合并进这类 jar 的内容，如果该数据集里一个版本都没有、也没有已知漏洞，同样算应用自己的。只在 Maven Central 以外的仓库发布的库（比如 Confluent 的）会因此被当作应用自己的，路径可能从它里面开始；联网时也一样，除非用 `--maven-repo` 指明那个仓库。名称或版本不在公开名单里、因此[没有查询](network.md#不确定是否公开的-maven-名称)的库同样如此

另一些入口是推断的，与按名称推断的一步同级：

- 应用的 `web.xml` 声明的 servlet、filter 和 listener
- 被另一个应用文件点名的类（Spring XML 里的 bean、`web.xml` 里的上下文类）
- 在 war 里，库的 `web-fragment.xml` 声明的、或库的 servlet 注解标出的 servlet、filter、listener，和库的 `ServletContainerInitializer`。

应用类目录为空时，仍会从应用资源和清单推断入口。只在注释里出现的类名不算。

### 目标

目标是修复改动的类，以及公告正文点名的类（嵌套类也算，如 `Parser$Inner`）。两者都算：Log4Shell 的修复改的是 `JndiManager`，公告点名的是 `JndiLookup`。

#### 读哪些提交

修复从发现的各条记录所引用的 GitHub 提交和拉取请求的 diff 读出，分三层取：

1. 先取标为补丁（本地 `fixes` 数据集或本地 `nvd` 数据集里 NVD 记录标的）以及 OSV 记录标为修复的全部；
2. 没有再取引用到的全部；
3. 仍没有，取 Apache Tomcat 安全页为该 CVE 列出的（来自本地 `fixes` 数据集）。

取到哪一层，它的提交和拉取请求都读。从不取：漏洞库自己的提交。

#### 被当作其他项目的提交

被引用的提交所在仓库不在该包已归属记录引用过的仓库之中时（这些记录一个仓库都没引用时就是全部），`fixes` 数据集把它当作其他项目（比如捆绑了该组件的产品）的提交。

这是推断，因为那些记录可能只引用了项目的部分仓库：这样的提交不凭 NVD 的补丁标记（`targets_from` 写明被略过的标记，没留下任何提交或拉取请求时写在 `fix.note`）或单纯引用取用，OSV 记录标为修复时照取。

数据集因为没有旁证（NVD 没标、也没有别的记录引用那个仓库）而划开的提交，等 NVD 标为补丁或 OSV 记录标为修复后就取，只被引用时不取；1.3.0 之前同步的数据集没写划开的原因，在 `db sync fixes` 之前都按这一种对待。

#### diff 从哪里来

本地 `fixes` 数据集已读过的提交直接用；其余的，以及较早版本读的，本版本取过的从缓存读，没取过的去取。

较早版本读的，在 `db sync fixes` 重新读过之前一直如此：`db status` 会报出还有几个，扫描时没取到的（比如离线）会写明缺了几个，并提示同步。git

加了引号的路径（比如含非 ASCII 字节的）照 git 的写法还原；diff 超过 16 MB 的，或文件头读不了的（带引号的名字里有 git 不会写的转义、缺第二个路径），不读，并注明。

#### 结果里写什么

`targets_from` 写明来源、层、谁标的、diff 从哪里读的，如 `fix commits (marked as the patch in the local fixes dataset; read from the local fixes dataset)`；最后一层写 `cited, none marked as the fix`，让依据较弱这一点看得出来。

`targets_total` 是目标数，`targets_searched` 是其中在有入口的应用里、没被遮住的个数：有目标被遮住（`shadowed_targets`）或只在没有入口的地方时，它比前者少。

#### 只含常量的类

只含编译期常量的类（至少有一个字段且全部是带 `ConstantValue` 的 `static final`，仅有 `()V` 签名的 `<init>`/`<clinit>` 方法，父类为 `java.lang.Object`，无接口、无类注解，且不引用其他非 JDK 类）会被排除在目标之外并列在 `constants_only_targets`，因为 `javac` 会把常量的值直接复制进使用它的代码、运行时不再引用该类；排除后不剩目标时，这一对记为 `not_analysed`（`constants_only`）。

### 步骤

从一个类到下一个类的每一步，按证据分为以下三种。

#### `bytecode`

走这一步的条件是：这个类调用下一个类的方法、使用它的字段、创建它、继承或实现它，或用它的方法做 lambda、方法引用（造出的函数对象被调用时就会执行）。

#### `name_rule`

满足以下之一就走这一步：

- 类名符合下文的[反射推断规则](#由常量拼出的类名)
- 这个类的字符串常量或类字面量（`Foo.class`）写着下一个类的名字
- `META-INF/services` 文件把下一个类登记为实现
- 这个类按名称读取的资源列出了它（一个常量里用逗号、分号或空白列了几个名字时，逐个算）
- 这个类把下一个类的某个方法的方法句柄当常量加载，却看不到对句柄的调用

按名读取 `META-INF/MANIFEST.MF` 不产生到清单所列类的步骤。反射可以创建、调用这样点了名的类。

同名类内容不同的几份里只有部分才有的一步，以及起点是按文件或框架规则推断的入口的整条链，也是这一级。

#### `type_hierarchy`

走这一步的条件是：这个类经动态分派（`invokevirtual`、`invokeinterface`）调用某个类型的实例方法，下一个类是这个类型的子类型、声明了同名同描述符的非抽象实例方法，它本身或继承这个方法（中间没有别的类再声明它）的子类可以实例化，但搜索到达的代码都没有创建它（类层次分析，CHA）。

这样的一步从不构成潜在路径，只用于 `if_created`，其 `assumes` 点名必须被创建的类。

### 由常量拼出的类名

调用 `Class.forName` 或 `ClassLoader.loadClass` 的类，还会按同一份类文件里的字符串常量推断拼出的名字。

常量要用作前缀或后缀，必须由 `ldc` 或 `ldc_w` 加载，且同一方法里有字符串拼接。拼接包括调用 `StringBuilder.append`、`StringBuffer.append`、`String.concat`，以及由 `StringConcatFactory` 引导的 `invokedynamic`。

点分前缀至少三段，可以停在半个标识符上。后缀以 `.` 或 `$` 开头，后接标识符。中间是非空的一段标识符字符，如 `org.apache.activemq.openwire.v` + `12` + `.MarshallerFactory`。没有后缀时，前缀必须以点结尾，后面只能接不含 `$` 的简单类名。

这个较宽的规则排除 `java.`、`javax.`、`jdk.`、`sun.`、`com.sun.`，同一模式匹配超过 32 个类就全部跳过。已经是完整类名的常量仍按完整名字匹配。推断排除自身，也不能证明调用实际收到了哪些字符串。

### 读类的哪些内容

只算类的代码真正做的事：调用、读写、创建、加载的指令，以及它执行的 `invokedynamic` 的引导方法；常量池里有、代码没用到的引用不构成一步。

读不了的类文件连同原因列出，不做猜测：文件被截断、含不该有的指令、操作数或常量、注解嵌套超过 32 层，或大于 16 MB。读的同时检查读到的部分；这不是 JVM 的校验，没读的部分不检查。

读不了的类文件不影响扫描的其他结果：组件、发现、计数和警告都与加 `--no-reachability` 时相同。

`META-INF/services` 文件照 `ServiceLoader` 的解码方式按 UTF-8 解码，不合 UTF-8 的字节换成替换字符，含这种字节的名字不点名任何类；其他文件不论什么编码，都按 ASCII 找类名。服务文件，以及注释按行写的其他文件（`.properties`、`spring.factories`、YAML），注释到行尾为止，行尾同 Java 一样只认 CR、LF 或两者相连，不认别的行分隔符；XML 注释到 `-->` 为止。

### 给出哪条链

到达的目标里，给出的链通向证据最强的那个；同样强的，公告点名的类优先于只是修复改动过的类；再取按名称推断的步数最少的，再取总步数最少的。

在类这一级，经接口的调用不需要推断：创建实现类的那个类引用了它，搜索从那里就能到。用反射的类计入 `insufficient_evidence`，因为它们还可能到达名称规则推断不到的类。

## 示例：Log4Shell

Spring Web 应用里的 Log4Shell 说明了为什么要跟着名称走。log4j-api 在运行时经 `META-INF/services` 文件和一个类字面量找到 log4j-core，log4j-core 的 `Interpolator` 又按类名加载 `JndiLookup`：

```
OrderController → LogManager → Provider → Log4jProvider → Log4jContextFactory → AbstractConfiguration
  → Interpolator → JndiLookup
```

这条发现得到按名称推断的潜在路径；只看直接引用的搜索会报告未发现路径。

## 搜索不跟踪的情形

「未发现路径」只在分析看得到的范围内成立。分析不跟踪：

- 类名完全在运行时取得，或超出上述常量前后缀规则的反射
- 动态代理和运行时生成的字节码
- 按类型的依赖注入，以及上面所列入口之外的注解（应用自己的类全部算作入口）
- 从交付物之外加载的类（应用服务器的、插件的、JDK 的）
- JDK 的回调，除非被回调的类从别处能到达
- 反序列化：`Serializable` 类可以不经任何调用路径，从攻击者的流里实例化
- 不写完整类名来点名类的配置文件（XML、YAML、properties）
- 调用 Java 代码的脚本、模板和表达式语言。存进代码库的脚本和页面，助手可以[搜索和阅读](mcp.md#脚本和页面)
- 原生代码

## 结果里的写法

`binwitness.json` 在顶层的 `reachability` 里把这些统一写明一次：声明、每个应用读到和到达的类、按种类分的入口类、读不了的类文件及原因、读不了的可能点名类的文件（`web.xml`、服务文件等，`unreadable_resources`）、不覆盖的内容。

单个条目损坏时，其他条目照常分析。整个 jar 打不开时，因无法确定其中的类数，在 `unreadable_classes` 中计为一个缺口。

摘要的 `reachable` 一行统计各答案的数量，给出未分析的占比及原因（`no_target` 的各种情况在 JSON 摘要的 `no_target_because` 里计数）、有多少对所依据的修复提交没能读全（JSON 摘要里的 `fix_partly_unread`）、有多少对有目标没被搜索（`targets_partly_searched`），以及有多少对有含该组件的应用没被搜索（`applications_partly_searched`）；最严重的发现标的是它影响的各组件里最强的答案，影响几个组件时再注明各条路径的证据（`[path: bytecode in 1, by name in 1 of 2 components]`、`[no path found; some fix commits unread]`）。有目标或有含该组件的应用没被搜索时，每处输出都在「no path found」旁边写明只搜索了一部分（`[no path found; only partly searched]`）。

## 耗时

读取并搜索一个含 24 个 jar、10,224 个类的 war，扫描约多花两秒半；每个修复 diff 只取一次，同时最多取四个，缓存的是从中读出的类名。

失败五次后，这次扫描不再向 GitHub 发请求；以前扫描读到的结果照样使用。
