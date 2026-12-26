"""Whether a line of a file still means what it did: where it stands may move, what it stands in may not."""
import time

import pytest

from binwitness.context import Layout


def told(path, before, cited, after, nth=1):
    """What is said in ``after`` of the ``nth`` line that reads ``cited`` in ``before``, by what is around it alone."""
    lines = before.split("\n")
    at = [i for i, line in enumerate(lines) if line.strip() == cited][nth - 1]
    return Layout(path, after.split("\n")).holds(Layout(path, lines).kept(at) | {"whole": "of another file"})


def still(*asked, **more):
    return told(*asked, **more) == "same"


PROPERTIES = "a.b=1\nmode=strict\nlist=one,\\\n  two,\\\n  three\n"
YAML = "server:\n  port: 9090\nlib:\n  safe:\n    enabled: true\n  old:\n    enabled: false\n"
LIST = "env:\n  - name: MODE\n    value: strict\n  - name: OTHER\n    value: loose\n"
SPRING = "mode: strict\n---\nspring:\n  profiles: prod\nmode: loose\n"
PODS = "kind: Pod\nmetadata:\n  name: one\nspec:\n  root: true\n---\nkind: Pod\nmetadata:\n  name: two\nspec:\n  root: true\n"
XML = ("<web-app>\n  <display-name>x</display-name>\n  <servlet>\n    <servlet-name>s</servlet-name>\n"
       "    <servlet-class>org.lib.S</servlet-class>\n    <init-param>\n      <param-name>mode</param-name>\n"
       "      <param-value>strict</param-value>\n    </init-param>\n  </servlet>\n  <listener>\n"
       "    <listener-class>org.lib.L</listener-class>\n  </listener>\n</web-app>\n")
TYPED = "<!DOCTYPE web-app [\n<!ENTITY about \"<b>x</b>\">\n]>\n" + XML
TABLES = '[[part]]\nname = "a"\non = true\n[[part]]\nname = "b"\non = false\n'
JSON = '{\n  "a": 1,\n  "lib": {\n    "safe": true\n  },\n  "all": [\n    {\n      "name": "x",\n      "on": true\n    }\n  ]\n}\n'
INI = "[one]\nmode = strict\nother = 1\n[two]\nmode = loose\n"
CODE = ("const lib = require('lib')\nfunction one(x) {\n  if (x) {\n    lib.parse(x)\n  } else {\n    lib.skip(x)\n  }\n}\n"
        "function two(x) {\n  return x\n}\n")
NESTED = "a:\n  list:\n    - name: one\n      mode: strict\n      deep:\n        on: true\n    - name: two\n      mode: strict\n  text: >-\n    # no comment\n    more\n"
FLOW = 'a: {name: x, list: [1,\n  2], "q": "a # b"}\nmode: strict\n'
WRAPPED = "a:\n  text: one\n    two\n    three\n  quoted: \"one\n    two: x\n    three\"\n"
JAVA = ("package a;\nimport org.lib.Parser;\nimport org.lib.Other;\n/** What it is. */\n@Service\npublic class A extends B {\n"
        "  private final Parser parser = new Parser('\"', \"{\");\n  int n = 1;\n  @Get(\"/x\")\n  void one(String x) {\n    if (safe(x)) {\n"
        "      parser.parse(x);\n    }\n  }\n  /* two */\n  void two() {\n    n = 2; // }\n  }\n  static class In {\n    void three() {\n"
        "      use();\n    }\n  }\n}\n")
KOTLIN = ("import org.lib.Parser\n\n@Service\nclass A(val x: Int) {\n  val parser = Parser()\n  val other = 1\n\n  fun one(s: String) =\n    parser.parse(s)\n\n"
          "  fun two() {\n    run { it }\n  }\n}\n")
SCRIPT = ("import {parse} from 'lib'\nimport other from 'other'\nconst re = /[/{]\\/`/g\nconst text = `a ${ {b: `}`} } {`\nexport class A {\n  static x = 1\n"
          "  one(x) {\n    return parse(x)\n  }\n  two() { return 2 / 1 }\n}\nmodule.exports = {\n  a: 1,\n  b: function () {\n    parse(2)\n  }\n}\n")
PYTHON = ("import lib\nimport os\nfrom other import (\n    a,\n    b,\n)\n\n\n@app.route(\n    '/x')\n@guard\ndef one(x):\n    \"\"\"What\nit does.\"\"\"\n"
          "    if x:\n        lib.parse(x)\n    else:\n        pass\n\n\nclass B(Base):\n    safe = True\n\n    # note\n    def two(self):\n"
          "        return lib.other(1,\n    2)\n\n    def three(self):\n        return 3\n\n\nif os.name == 'nt':\n    lib.setup()\nelse:\n    lib.none()\n")
GRADLE = "plugins {\n    id 'java'\n}\ndependencies {\n    implementation 'org.lib:lib:1.0'\n    testImplementation 'x:y:1'\n}\nrepositories { mavenCentral() }\n"
TOML = ("title = 'x'\n[lib]\nmode = \"strict\"  # note\nlist = [\n  'one',\n  # note\n  'two',\n]\ntext = \"\"\"\n[no.table]\n\"\"\"\n[lib.sub]\non = true\n"
        "[[part]]\nname = 'a'\n[part.sub]\non = true\n[[part]]\nname = 'b'\n[part.sub]\non = true\n")
RECORD = "<config>\n  <mode>strict</mode>\n  <type>org.lib.T</type>\n</config>\n"
POM = "<project>\n  <groupId>g</groupId>\n  <name>x</name>\n  <build>\n    <a>1</a>\n  </build>\n  <modules>\n    <module>one</module>\n  </modules>\n</project>\n"
BLOCKS = "a 1;\nserver {\n  # note\n  deny all;\n  location / {\n    allow x;\n  }\n}\n"

MOVED = [
    ("application.properties", PROPERTIES, "mode=strict", "# note\n\nnew=1\n" + PROPERTIES),
    ("application.properties", PROPERTIES, "two,\\", "new=1\n" + PROPERTIES),
    ("application.properties", PROPERTIES, "mode=strict", PROPERTIES.replace("a.b=1", "a.b=2")),
    ("application.yml", YAML, "enabled: true", "# note\nother: 1\n" + YAML),
    ("application.yml", YAML, "enabled: true", YAML.replace("9090", "9091").replace("enabled: false", "enabled: maybe")),
    ("deploy.yaml", LIST, "value: strict", LIST.replace("loose", "looser")),
    ("deploy.yaml", LIST, "value: strict", "other: x\n" + LIST + "  - name: THIRD\n    value: a\n"),
    ("application.yml", SPRING, "mode: strict", "other: 1\n" + SPRING),
    ("WEB-INF/web.xml", XML, "<param-value>strict</param-value>", "<!-- note -->\n" + XML),
    ("WEB-INF/web.xml", XML, "<param-value>strict</param-value>", XML.replace("org.lib.L", "org.lib.M").replace(">x<", ">y<")),
    ("WEB-INF/web.xml", XML, "<display-name>x</display-name>", XML.replace("strict", "loose")),
    ("x.json", JSON, '"safe": true', JSON.replace('"a": 1,', '"a": 1,\n  "b": 2,')),
    ("x.json", JSON, '"safe": true', JSON.replace('"safe": true', '"safe": true,\n    "more": 1')),
    ("x.json", JSON, '"on": true', JSON.replace('"a": 1', '"a": 3')),
    ("x.ini", INI, "mode = strict", "[zero]\na = 1\n" + INI.replace("loose", "looser")),
    ("web/index.js", CODE, "const lib = require('lib')", "// note\n" + CODE.replace("return x", "return 1")),
    ("web/index.js", CODE, "lib.parse(x)", CODE.replace("return x", "return 1")),
    ("META-INF/services/javax.x", "a.B\nc.D\n", "c.D", "# note\nc.D\ne.F\n"),
    ("notes.txt", "  value\n", "value", "# note\n  value\n"),
    ("WEB-INF/web.xml", TYPED, "<param-value>strict</param-value>", TYPED.replace("<init-param>", "<init-param>\n      <!-- note -->")),
    ("application.properties", PROPERTIES, "list=one,\\", PROPERTIES.replace("  two", "      two")),
    ("application.properties", "my.main-key=1\nb=2", "b=2", "my.mainKey=1\nb=2"),
    ("a.properties", "main-key=1\nmainKey=2", "main-key=1", "main-key=1\nmainKey=3"),
    ("application.yml", YAML, "enabled: true", YAML.replace("  safe:", "  safe:   # note\n\n    # more")),
    ("a.yaml", NESTED, "mode: strict", NESTED.replace("name: two", "name: three").replace("more", "less")),
    ("a.yaml", NESTED, "on: true", NESTED.replace("name: two", "name: three")),
    ("a.yaml", NESTED, "# no comment", "b: 1\n" + NESTED.replace("one", "uno")),
    ("a.yaml", FLOW, "mode: strict", FLOW.replace("name: x", "name: y")),
    ("a.yaml", FLOW, '2], "q": "a # b"}', FLOW + "b: 1\n"),
    ("a.yaml", "a: &one\n  b: 1\nc: &two\n  d: 1\ne: *one\n", "e: *one", "a: &one\n  b: 1\nc: &two\n  d: 2\ne: *one\n"),
    ("a.yaml", "a: &x 1\nb: *x\nc: &x 2\n", "b: *x", "a: &x 1\nb: *x\nc: &x 3\n"),
    ("a.yaml", "a:\n- b: 1\n- c: 1\n", "- b: 1", "a:\n- b: 1\n- c: 2\n"),
    ("application.yml", "lib.mode: strict\nlib.other: 1\n", "lib.mode: strict", "lib.mode: strict\nlib.other: 2\n"),
    ("a.yaml", WRAPPED, "two", WRAPPED.replace("three\"", "four\"")),
    ("a.yaml", "a: http://x#y\nb: 1\n", "a: http://x#y", "a: http://x#y  \nb: 1\n".replace("  ", "")),
    ("A.java", JAVA, "parser.parse(x);", JAVA.replace("n = 2;", "n = 3;").replace("int n = 1;", "int n = 5;")),
    ("A.java", JAVA, "parser.parse(x);", JAVA.replace("org.lib.Other", "org.lib.More").replace("package a;", "package a;\nimport b.C;")),
    ("A.java", JAVA, "parser.parse(x);", JAVA.replace("    if (safe(x))", "    // note\n\n    /* more\n*/ if (safe(x))")),
    ("A.java", JAVA, "use();", JAVA.replace("safe(x)", "true")),
    ("A.java", JAVA, "int n = 1;", JAVA.replace("safe(x)", "true")),
    ("A.java", JAVA, "public class A extends B {", JAVA.replace("safe(x)", "true")),
    ("A.kt", KOTLIN, "parser.parse(s)", KOTLIN.replace("val other = 1", "val other = 2").replace("run { it }", "stop()")),
    ("a.js", SCRIPT, "return parse(x)", SCRIPT.replace("static x = 1", "static x = 2").replace("return 2 / 1", "return 3 / 1")),
    ("a.ts", SCRIPT, "static x = 1", SCRIPT.replace("return 2 / 1", "return 3 / 1").replace("a: 1", "a: 2")),
    ("a.py", PYTHON, "lib.parse(x)", PYTHON.replace("return 3", "return 4").replace("safe = True", "safe = False")),
    ("a.py", PYTHON, "return lib.other(1,", PYTHON.replace("return 3", "return 4").replace("# note", "# more\n\n    # and more")),
    ("a.py", PYTHON, "safe = True", PYTHON.replace("return 3", "return 4")),
    ("build.gradle", GRADLE, "implementation 'org.lib:lib:1.0'", "// note\n" + GRADLE.replace("id 'java'", "id 'war'")),
    ("a.toml", TOML, 'mode = "strict"  # note', "a = 1\n" + TOML.replace("'one'", "'uno'")),
    ("a.toml", TOML, "'two',", TOML.replace("  # note\n  'two'", "  'two'")),
    ("a.toml", TOML, "on = true", TOML.replace("'a'", "'c'")),
    ("a.xml", RECORD, "<mode>strict</mode>", RECORD.replace("  <type>", "\n  <!-- note -->\n  <type>")),
    ("pom.xml", POM, "<name>x</name>", POM.replace("<a>1</a>", "<a>2</a>").replace("<groupId>g<", "<groupId>h<")),
    ("a.xml", XML, "<listener>", XML.replace("strict", "loose")),
    ("server.conf", BLOCKS, "allow x;", BLOCKS.replace("# note", "# more\n\n  # and more").replace("a 1", "a 2")),
    ("a.json", '// note\n{"a": {"b": 1,\n"c": 2}}', '"c": 2}}', '{"a": {"b": 1,\n"c": 2}}'),
    ("a.jsonl.json", '{"a": 1}\n{"a": 2}', '{"a": 2}', '{"a": 3}\n{"a": 2}'),
]
OTHER = [
    ("setup.cfg", "[one]\nneeds =\n  first\n  second\n", "needs =", "[one]\nneeds =\n  first\n  third\n"),
    ("x.toml", TABLES, "on = true", TABLES.replace('"a"', '"c"')),
    ("web/index.js", CODE, "lib.parse(x)", CODE.replace("    lib.parse(x)", "    lib.check(x)\n    lib.parse(x)")),
    ("application.properties", PROPERTIES, "mode=strict", PROPERTIES.replace("mode=strict", "mode=loose")),
    ("application.properties", PROPERTIES, "mode=strict", PROPERTIES + "mode=loose\n"),         # the last one counts
    ("application.properties", PROPERTIES, "list=one,\\", PROPERTIES.replace("three", "four")),
    ("application.properties", "a=1\n#---\nspring.config.activate.on-profile=x\nmode=strict\n", "mode=strict",
     "a=1\n#---\nspring.config.activate.on-profile=y\nmode=strict\n"),
    ("application.yml", YAML, "enabled: true", YAML.replace("safe:", "unsafe:")),
    ("application.yml", YAML, "enabled: true", YAML.replace("true", "TEMP").replace("false", "true").replace("TEMP", "false")),
    ("application.yml", YAML, "enabled: true", YAML.replace("    enabled: true\n", "    enabled: true\n    enabled: false\n")),
    ("application.yml", YAML, "safe:", YAML.replace("enabled: true", "enabled: false")),
    ("deploy.yaml", LIST, "value: strict", LIST.replace("MODE", "MOOD")),
    ("deploy.yaml", "run: |\n  first\n  second\n", "first", "run: |\n  first\n  third\n"),
    ("application.yml", SPRING, "mode: strict", SPRING.replace("loose", "none")),
    ("application.yml", SPRING, "mode: loose", SPRING.replace("prod", "test")),
    ("deploy.yaml", PODS, "root: true", PODS.replace("root: true", "root: false", 1)),
    ("WEB-INF/web.xml", XML, "<param-value>strict</param-value>", XML.replace(">mode<", ">mood<")),
    ("WEB-INF/web.xml", XML, "<param-value>strict</param-value>", XML.replace("org.lib.S", "org.lib.T")),
    ("WEB-INF/web.xml", XML, "<servlet>", XML.replace("strict", "loose")),
    ("x.json", JSON, '"safe": true', JSON.replace('"lib"', '"bib"')),
    ("x.json", JSON, '"on": true', JSON.replace('"name": "x"', '"name": "y"')),
    ("x.ini", INI, "mode = strict", INI.replace("[one]", "[uno]")),
    ("web/index.js", CODE, "lib.parse(x)", CODE.replace("if (x)", "if (!x)")),
    ("web/index.js", CODE, "lib.skip(x)", CODE.replace("if (x)", "if (!x)")),
    ("web/index.js", CODE, "lib.parse(x)", CODE.replace("function one", "function uno")),
    ("web/index.js", CODE, "function two(x) {", CODE.replace("return x", "return 1")),
    ("web/index.js", CODE, "lib.parse(x)", CODE.replace("    lib.parse(x)", "    lib.parse( x)")),
    ("a.properties", "mode=strict\nm\\u006fde=loose", "mode=strict", "mode=strict\nm\\u006fde=open"),
    ("a.properties", "mode=strict\nm\\ode=loose", "mode=strict", "mode=strict\nm\\ode=open"),
    ("a.properties", "mode=strict\nmo\\\n  de=loose", "mode=strict", "mode=strict\nmo\\\n  de=open"),
    ("a.properties", "mode=strict", "mode=strict", "note=x\\\nmode=strict"),
    ("application.properties", "my.main-key=1\nmy.mainKey=2", "my.main-key=1", "my.main-key=1\nmy.mainKey=3"),
    ("application.properties", "a=1\n#---\nspring.config.activate.onProfile=x\nmode=strict\n", "mode=strict",
     "a=1\n#---\nspring.config.activate.onProfile=y\nmode=strict\n"),
    ("application.properties", "mode=strict\n#---\nspring.profiles=x\nmode=loose\n", "mode=strict",
     "mode=strict\n#---\nspring.profiles=y\nmode=loose\n"),
    ("application.yml", "enabled: &on true\nsafe: *on", "safe: *on", "enabled: &on false\nsafe: *on"),
    ("application.yml", "d: &policy\n  enabled: true\nserver:\n  <<: *policy", "<<: *policy", "d: &policy\n  enabled: false\nserver:\n  <<: *policy"),
    ("a.yml", "a: &a\n  b: 1\nc: &c\n  <<: *a\nd: *c", "d: *c", "a: &a\n  b: 2\nc: &c\n  <<: *a\nd: *c"),
    ("a.yml", "a: &a {b: 1}\nd: [*a, 2]", "d: [*a, 2]", "a: &a {b: 2}\nd: [*a, 2]"),
    ("a.yml", "a: &a\n  b: 1\nd:\n  <<: *a\n  e: 1", "e: 1", "a: &a\n  b: 1\nd:\n  <<: *a\n  e: 1\n  e: 2"),
    ("application.yml", "spring: {config: {activate: {on-profile: prod}}}\nmode: strict", "mode: strict",
     "spring: {config: {activate: {on-profile: dev}}}\nmode: strict"),
    ("application.yml", 'spring:\n  "profiles": prod\nmode: strict', "mode: strict", 'spring:\n  "profiles": dev\nmode: strict'),
    ("application.yml", "spring:\n  config:\n    activate:\n      onProfile: prod\nmode: strict", "mode: strict",
     "spring:\n  config:\n    activate:\n      onProfile: dev\nmode: strict"),
    ("application.yml", "spring:\n  profiles:\n    - prod\nmode: strict", "mode: strict", "spring:\n  profiles:\n    - dev\nmode: strict"),
    ("application.yml", "p: &p {activate: {on-profile: a}}\nspring:\n  config: *p\nmode: strict", "mode: strict",
     "p: &p {activate: {on-profile: b}}\nspring:\n  config: *p\nmode: strict"),
    ("application.yml", "mode: strict\n---\nspring.config.activate.on-profile: prod\nmode: loose", "mode: strict",
     "mode: strict\n---\nspring.config.activate.on-profile: dev\nmode: loose"),
    ("application.yml", "lib:\n  mode: strict\n---\nlib.mode: loose", "mode: strict", "lib:\n  mode: strict\n---\nlib.mode: open"),
    ("application.yml", "lib.mode: loose\n---\nlib:\n  mode: strict", "lib.mode: loose", "lib.mode: loose\n---\nlib:\n  mode: open"),
    ("application.yml", "lib:\n  mode: strict\n---\nlib: {mode: loose}", "mode: strict", "lib:\n  mode: strict\n---\nlib: {mode: open}"),
    ("application.yml", "lib:\n  list:\n    - one\n---\nlib.list: a", "- one", "lib:\n  list:\n    - one\n---\nlib.list: b"),
    ("deploy.yaml", "kind: Pod\nmetadata:\n  name: left\nspec:\n  root: true", "root: true", "kind: Pod\nmetadata:\n  name: right\nspec:\n  root: true"),
    ("deploy.yaml", "kind: Pod\nmetadata: {name: left}\nroot: true", "root: true", "kind: Pod\nmetadata: {name: right}\nroot: true"),
    ("a.yaml", "lib:\n  mode:\ttrue", "mode:\ttrue", "web:\n  mode:\ttrue"),
    ("a.yaml", NESTED, "on: true", NESTED.replace("name: one", "name: uno")),
    ("a.yaml", NESTED, "- name: one", NESTED.replace("on: true", "on: false")),
    ("a.yaml", NESTED, "# no comment", NESTED.replace("more", "less")),
    ("a.yaml", FLOW, '2], "q": "a # b"}', FLOW.replace("name: x", "name: y")),
    ("a.yaml", FLOW, 'a: {name: x, list: [1,', FLOW.replace("a # b", "a # c")),
    ("a.yaml", WRAPPED, "two", WRAPPED.replace("one\n    two\n", "none\n    two\n")),
    ("a.yaml", WRAPPED, "two: x", WRAPPED.replace("quoted", "other")),
    ("a.yaml", WRAPPED, "two: x", WRAPPED.replace('three"', 'four"')),
    ("a.xml", '<r xmlns="urn:a">\n<k>v</k>\n</r>', "<k>v</k>", '<r xmlns="urn:b">\n<k>v</k>\n</r>'),
    ("a.xml", "<r>\n<k>v</k>\n</r>", "<k>v</k>", "<r>\n<!--\n<k>v</k>\n-->\n</r>"),
    ("a.xml", "<r>\n<!--\n<k>v</k>\n-->\n</r>", "<k>v</k>", "<r>\n<k>v</k>\n</r>"),
    ("a.xml", "<r>\n<k>v</k>\n<k>v</k>\n</r>", "<k>v</k>", "<r>\n<k>v</k>\n<k>w</k>\n</r>"),
    ("a.xml", "<r>\n<k>v</k>\n<k>v</k>\n</r>", "<k>v</k>", "<r>\n<k>v</k>\n</r>"),
    ("a.xml", RECORD, "<mode>strict</mode>", RECORD.replace("org.lib.T", "org.lib.U")),
    ("a.xml", "<r>\n<a x='1'>\n<b>1</b></a><a>\n<b>2</b></a>\n</r>", "<b>1</b></a><a>", "<r>\n<a x='2'>\n<b>1</b></a><a>\n<b>2</b></a>\n</r>"),
    ("a.xml", "<r>\n<![CDATA[ a\nx\n<!-- b --> ]]>\n</r>", "x", "<r>\n<![CDATA[ a\nx\n<!-- c --> ]]>\n</r>"),
    ("web.xml", TYPED, "<param-value>strict</param-value>", TYPED.replace("<b>x</b>", "<b>y</b>")),
    ("a.xml", "<web-app>\n<servlet>\n<servlet-class>org.a.A</servlet-class>\n<init-param><param-name>mode</param-name>\n<param-value>x</param-value>"
     "</init-param></servlet>\n</web-app>", "<param-value>x</param-value></init-param></servlet>",
     "<web-app>\n<servlet>\n<servlet-class>org.a.A</servlet-class>\n<init-param><param-name>allow</param-name>\n<param-value>x</param-value>"
     "</init-param></servlet>\n</web-app>"),
    ("a.json", '{"x":1}', '{"x":1}', '{"x":2}'), ("a.json", '{"prod": {\n"safe": true\n}}', '"safe": true', '{"dev": {\n"safe": true\n}}'),
    ("a.json", '{"a": 1,\n"a": 2}', '{"a": 1,', '{"a": 1,\n"a": 3}'), ("a.json", '{"a": 1,\n"\\u0061": 2}', '{"a": 1,', '{"a": 1,\n"\\u0061": 3}'),
    ("a.json", '{"a": [\n1,\n2]}', "1,", '{"b": [\n1,\n2]}'), ("a.json", '{"a": {\n"b": 1}}', '{"a": {', '{"a": {\n"b": 2}}'),
    ("a.json", '{\n"b": 1}', '"b": 1}', '{\n/*\n"b": 1}\n*/}'),
    ("a.ini", "[p]\nmode =\n  strict\n  safe", "strict", "[p]\nmode =\n  strict\n  unsafe"),
    ("a.ini", "[p]\nmode = strict\n", "mode = strict", "[p]\nmode = strict\nMODE = loose\n"),
    ("a.ini", INI, "[one]", INI.replace("strict", "loose")),
    ("a.toml", TOML, "'two',", TOML.replace("'one'", "'uno'")), ("a.toml", TOML, "on = true", TOML.replace("[lib.sub]", "[lib.other]")),
    ("a.toml", "[[a]]\nn = 1\n[a.sub]\non = true\n", "on = true", "[[a]]\nn = 2\n[a.sub]\non = true\n"),
    ("a.toml", TOML, "[lib]", TOML.replace("strict", "loose")), ("a.toml", TOML, "[no.table]", TOML.replace("text =", "more =")),
    ("x.js", "if (trusted) {\nlib.parse(x);\n}", "lib.parse(x);", "if (!trusted) {\nlib.parse(x);\n}"),
    ("A.java", JAVA, "parser.parse(x);", JAVA.replace("safe(x)", "true")),
    ("A.java", JAVA, "parser.parse(x);", JAVA.replace('@Get("/x")', '@Get("/y")')),
    ("A.java", JAVA, "parser.parse(x);", JAVA.replace("@Service\n", "")), ("A.java", JAVA, "parser.parse(x);", JAVA.replace("extends B", "extends C")),
    ("A.java", JAVA, "void one(String x) {", JAVA.replace("safe(x)", "true")),
    ("A.java", JAVA, "private final Parser parser = new Parser('\"', \"{\");", JAVA.replace("org.lib.Parser", "org.other.Parser")),
    ("A.java", JAVA, "use();", JAVA.replace("class In", "class Out")),
    ("A.java", JAVA, "use();", JAVA.replace("      use();", "      /*\n      use();\n      */")),
    ("A.java", JAVA, "use();", JAVA.replace("      use();", '      x = """\n      use();\n      """;')),
    ("A.kt", KOTLIN, "parser.parse(s)", KOTLIN.replace("fun one", "fun uno")), ("A.kt", KOTLIN, "parser.parse(s)", KOTLIN.replace("@Service", "@Test")),
    ("a.js", SCRIPT, "return parse(x)", SCRIPT.replace("'lib'", "'bib'")), ("a.js", SCRIPT, "return parse(x)", SCRIPT.replace("one(x)", "uno(x)")),
    ("a.js", SCRIPT, "parse(2)", SCRIPT.replace("b: function", "c: function")),
    ("a.js", "if (a)\n  use(x)\nelse\n  no(x)\n", "use(x)", "if (b)\n  use(x)\nelse\n  no(x)\n"),
    ("a.js", "if (a)\n  use(x)\nelse\n  no(x)\n", "no(x)", "if (b)\n  use(x)\nelse\n  no(x)\n"),
    ("a.py", PYTHON, "lib.parse(x)", PYTHON.replace("if x:", "if not x:")), ("a.py", PYTHON, "lib.parse(x)", PYTHON.replace("@guard\n", "")),
    ("a.py", PYTHON, "lib.parse(x)", PYTHON.replace("import lib", "import bib as lib")),
    ("a.py", PYTHON, "lib.none()", PYTHON.replace("'nt'", "'posix'")), ("a.py", PYTHON, "safe = True", PYTHON.replace("(Base)", "(Other)")),
    ("a.py", PYTHON, "return lib.other(1,", PYTHON.replace("    2)", "    3)")),
    ("a.py", "def f():\n    if a:\n        x()\n        y()\n", "y()", "def f():\n    if a:\n        x()\n    y()\n".replace("    y()", "        y()").replace("if a", "if b")),
    ("build.gradle", GRADLE, "implementation 'org.lib:lib:1.0'", GRADLE.replace("dependencies", "constraints")),
    ("a.kt", "fun a() =\n  b\n    .c()\n", ".c()", "fun a() =\n  d\n    .c()\n"), ("a.scala", "def a =\n  val b = 1\n  c(b)\n", "c(b)", "def a =\n  val b = 2\n  c(b)\n"),
    ("a.js", "do {\n  a()\n} while (b)\n", "a()", "do {\n  a()\n} while (c)\n"),
    ("server.conf", BLOCKS, "allow x;", BLOCKS.replace("deny all", "deny none")), ("server.conf", BLOCKS, "allow x;", BLOCKS.replace("location", "other")),
    ("server.conf", BLOCKS, "allow x;", BLOCKS.replace("    allow x;", "    /*\n    allow x;\n    */")),
    ("some.conf", "a = 1\nb = 2\n", "a = 1", "a = 1\nb = 2\na = 3\n"),
]
# Not of the form that is read here: only an unchanged file says that the line means the same.
UNREAD = [
    ("a.xml", "<r>\n<k>v</k>\n", "<k>v</k>"), ("a.xml", "<r>\n<k>v</k>\n</r><r/>", "<k>v</k>"), ("a.xml", "<a>\n<b>\n</a></b>", "<b>"),
    ("a.yml", "? a\n: b\nc: 1", "c: 1"), ("a.yml", "a: [1\nc: 1", "c: 1"), ("a.yml", "{{ x }}\nc: 1", "c: 1"), ("a.yml", "a: 'x\nc: 1", "c: 1"),
    ("a.json", '{"a": 1\n', '{"a": 1'), ("a.json", '{"a": 1]\n}', '{"a": 1]'), ("a.toml", "a = [1\nb = 2", "b = 2"),
    ("a.java", "class A {\n  int b;\n", "int b;"), ("a.js", "f(`x\ny()\n", "y()"), ("a.py", "f(\ny()\n", "y()"),
    ("a.js", "x\n" + "a" * (1 << 20), "x"), ("A.cs", 'class A {\n  b = @"c\n  d";\n}', "class A {"),
    ("a.jsp", "<% if (safe) { %>\n<%= parse(x) %>\n<% } %>", "<%= parse(x) %>"), ("run", "#!/bin/sh\ncheck || exit\nrun\n", "run"),
    ("Dockerfile", "FROM a\nUSER b\n", "USER b"), ("conf/env.sh", "A=1\nB=2\n", "A=1"),
]


@pytest.mark.parametrize("path, before, cited, after", MOVED, ids=range(len(MOVED)))
def test_a_line_that_only_moved_is_the_same(path, before, cited, after):
    assert still(path, before, cited, before) and still(path, before, cited, after)


@pytest.mark.parametrize("path, before, cited, after", OTHER, ids=range(len(OTHER)))
def test_a_line_that_means_something_else_is_not(path, before, cited, after):
    assert still(path, before, cited, before) and not still(path, before, cited, after)


def test_what_is_told_of_a_line_that_is_gone_and_of_one_that_stands_elsewhere():
    assert told("a.yml", YAML, "enabled: true", YAML.replace("safe:", "unsafe:")) == "elsewhere"
    assert told("a.yml", YAML, "enabled: true", "other: 1") == "gone"


@pytest.mark.parametrize("path, text, cited", UNREAD, ids=range(len(UNREAD)))
def test_in_a_file_that_cannot_be_read_nothing_is_said_to_be_the_same_unless_all_is(path, text, cited):
    lines = text.split("\n")
    kept = Layout(path, lines).kept([line.strip() for line in lines].index(cited))
    assert Layout(path, lines).holds(kept) == "same"
    assert Layout(path, [*lines, ""]).holds(kept) == "unknown" and Layout(path, ["other"]).holds(kept) == "gone"


def test_a_line_that_is_there_too_often_to_look_at_each(monkeypatch):
    layout, other = Layout("x.js", ["f {", "  a", "}", "g {", "  a", "}"]), Layout("x.js", ["h {", "  a", "}", "i {", "  a", "}"])
    assert other.holds(layout.kept(1)) == "elsewhere"
    monkeypatch.setattr("binwitness.context.LIKE_LINES_MAX", 1)
    assert other.holds(layout.kept(1)) == "unknown"


def test_broken_or_unusual_files_are_read_all_the_same():
    for path in ("a.xml", "a.yml", "a.json", "a.properties", "a.ini", "a.toml", "a.txt", "a.conf", "a.java", "a.js", "a.py", "META-INF/services/x"):
        for text in ("", "x", "<a><b></a>", "<a b='", "<!--", "\t- : [", "\\", "[", "{", "}\n}\n  x", "- - - a\n  b", "a\\\n\\\n"):
            lines = text.split("\n")
            for at in range(len(lines)):
                assert Layout(path, lines).holds(Layout(path, lines).kept(at)) == "same", (path, text)


@pytest.mark.parametrize("path, text", [
    ("a.xml", "<a>" + "<b>\n" * 30_000), ("a.xml", "<r>" + "<b>x</b>\n" * 30_000 + "</r>"), ("a.xml", "<!--\n" * 50_000),
    ("a.xml", "<r>\n<p>\n" + "<b>x</b>\n" * 30_000 + "</p>\n</r>"), ("a.yml", "a:\n" + "  b: 1\n" * 30_000),
    ("a.yml", "".join(" " * n + "a:\n" for n in range(1500))), ("a.txt", "x\n" + "  y\n" * 30_000),
    ("a.properties", "a=1\n" * 30_000), ("a.json", "[\n" + " {\n  1\n" * 30_000), ("a.txt", "{\n" * 30_000 + " x\n" * 30_000),
    ("a.yml", "a: &a 1\n" * 15_000 + "b: *a\n" * 15_000), ("a.yml", "a:\n" + "- b: 1\n  c: 1\n" * 15_000), ("a.toml", "[[a]]\nb = 1\n" * 15_000),
    ("a.xml", "<r>" + "<b/>\n" * 30_000 + "</r>"), ("a.json", "[\n" + '{"a": 1},\n' * 30_000 + "1]"), ("a.json", "[\n" * 30_000 + "]\n" * 30_000),
    ("A.java", "class A {\n" + "  int a;\n" * 30_000 + "}"), ("a.js", "f(1)\n" * 30_000), ("a.py", "f(1)\n" * 30_000), ("a.txt", "<!--\n" * 30_000), ("a.txt", "a = 1\n" * 15_000),
    ("a.js", "{\n" * 15_000 + "}\n" * 15_000), ("a.ini", "[a]\n" + "b=1\n" * 30_000)])
def test_a_long_file_of_like_lines_is_compared_in_a_moment(path, text):
    lines = text.split("\n")
    began = time.monotonic()
    kept = Layout(path, lines).kept(len(lines) // 2)
    Layout(path, lines).holds(kept | {"around": "of nothing here", "whole": "of another file"})
    assert time.monotonic() - began < 5
