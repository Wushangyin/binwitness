"""No name of the application's own is in what a masked server says, wherever the delivery has one.

Every name that somebody chose for this delivery has the mark ``zqx``: folders, archives, files, classes, coordinates, packages,
hosts. The delivery has what warnings are about as well: archives that cannot be opened, projects without their libraries,
requirements that are not found. A new field or warning that shows a name is therefore found here without a list of names to keep.
"""
import hashlib
import io
import json
import os
import re
import shutil
import tarfile

import pytest

from binwitness import basis, codesearch, codestore, masking
from binwitness.localdb import LocalDb
from binwitness.mcp_server import Config, Refused, Service, _scrub_unidentified_reason
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.places import public_sources
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_image, make_jar, make_zip
from test_localdb import fetcher, osv_zip

MARK = "zqx"
# The packages that a project or lock file states: no scan can tell a private one from one of a registry, and docs/mcp.md says so.
STATED = "zqxstated"
# What the caller said, and where whoever runs the server lets it scan and keeps the results.
NOT_THE_DELIVERY = {"/query", "/results_dir", "/scanning", "/report"}
CVE = "CVE-2099-9999"
HUGE = "b" * (1 << 20)

POM = """<project><modelVersion>4.0.0</modelVersion>
<parent><groupId>com.zqxgroup</groupId><artifactId>zqxparent</artifactId><version>1.0-zqxver</version></parent>
<artifactId>{0}</artifactId><name>Zqx pomname</name><licenses><license><name>Zqx licence</name></license></licenses>
<dependencies>
<dependency><groupId>com.zqxgroup</groupId><artifactId>zqxdeclared</artifactId><version>1.0</version></dependency>
<dependency><groupId>net.zqxvendor.sdk</groupId><artifactId>zqxvendorart</artifactId><version>2.0-zqxv</version></dependency>
<dependency><groupId>zqxsingle</groupId><artifactId>zqxsingleart</artifactId><version>${{zqx.prop}}</version></dependency>
<dependency><groupId>org.vulnlib</groupId><artifactId>vulnlib</artifactId><version>1.0.0</version></dependency>
<dependency><groupId>org.springframework</groupId><artifactId>zqxnotreally</artifactId><version>1</version></dependency>
</dependencies></project>"""
WEB_XML = """<web-app><display-name>Zqx display</display-name><servlet><servlet-name>zqxservlet</servlet-name>
<servlet-class>com.zqxgroup.web.ZqxController</servlet-class>
<init-param><param-name>zqxparam</param-name><param-value>zqxvalue</param-value></init-param></servlet>
<servlet-mapping><servlet-name>zqxservlet</servlet-name><url-pattern>/zqxurl/*</url-pattern></servlet-mapping></web-app>"""
# What stands in start scripts: hosts, classes, passwords and tokens, wherever in a line.
START = """#!/bin/sh
export ZQX_TOKEN=zqxtoken
JAVA_OPTS="-Xmx1g -Dzqx.password=zqxpassword -Dspring.datasource.password=zqxpassword -Djava.rmi.server.hostname=zqxdb.zqxhost.example"
exec java $JAVA_OPTS -cp lib/zqxcore-1.0-zqxver.jar com.zqxgroup.boot.ZqxMain --password=zqxpassword --spring.config.location=/opt/zqx/conf/
curl -u zqxuser:zqxpassword https://zqxhost.example/zqxpath && com.zqxgroup.boot.ZqxMain
com.zqxgroup.boot.ZqxMain
"""
START_FILES = 13        # that have it
REQUIREMENTS = """-r zqxreq/zqxbase.txt
-c zqxconstraints.txt
--index-url https://zqxuser:zqxpassword@zqxhost.example/simple
zqxstated==1.0
zqxunpinned>=1
flask
jinja2==2.0
zqxegg @ git+https://git.zqxhost.example/zqxrepo.git@v1
git+https://git.zqxhost.example/zqxrepo2.git#egg=zqxegg2
./zqxlocalpackage
-e zqxeditable
"""


def locked_jar() -> bytes:
    data = bytearray(make_zip({"zqxsecretdir/zqxsecret.txt": "secret"}))
    data[6] |= 1
    data[data.index(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def nested(data: bytes, depth: int) -> bytes:
    for level in range(depth):
        data = make_zip({f"zqxlevel{level}/zqxnested{level}.zip": data})
    return data


def library() -> bytes:
    return make_jar("org.vulnlib", "vulnlib", "1.0.0", extra={
        "org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse",))})


def delivery() -> dict[str, bytes]:
    calls = (("org/vulnlib/Parser", "parse"),)
    core = make_jar("com.zqxgroup", "zqxcore", "1.0-zqxver", extra={
        "META-INF/maven/com.zqxgroup/zqxcore/pom.xml": POM.format("zqxcore"),
        "com/zqxgroup/core/ZqxEngine.class": make_class("com/zqxgroup/core/ZqxEngine", calls=calls),
        "static/zqxstaticdir/zqxhuge.yaml": f"a: {HUGE}\n", "zqxroot.yml": "zqxkey: zqxvalue\n",
        "static/zqxstaticdir/zqxscript.js": "/*! zqxscript v1.2.3 */ function zqx(){}"})
    vendored = make_jar("net.zqxvendor.sdk", "zqxsdk", "3.1", extra={
        "META-INF/maven/net.zqxvendor.sdk/zqxsdk/pom.xml": POM.format("zqxsdk"),
        "net/zqxvendor/sdk/ZqxClient.class": make_class("net/zqxvendor/sdk/ZqxClient")})
    merged = make_jar("com.zqxgroup", "zqxmerged", "1.0", extra={
        "META-INF/maven/org.mergedlib/mergedlib/pom.properties": "groupId=org.mergedlib\nartifactId=mergedlib\nversion=3.0\n",
        "META-INF/maven/net.zqxvendor/zqxinner/pom.properties": "groupId=net.zqxvendor\nartifactId=zqxinner\nversion=3.0\n",
        "META-INF/maven/net.zqxelsewhere/zqxforeign/pom.properties": "groupId=net.zqxelsewhere\nartifactId=zqxforeign\nversion=4.0-zqxv\n",
        "META-INF/maven/net.zqxelsewhere/zqxforeign/pom.xml": POM.format("zqxforeign").replace("com.zqxgroup", "net.zqxelsewhere", 1)
        .replace("1.0-zqxver", "4.0-zqxv").replace("zqxdeclared", "zqxcore"),
        "META-INF/maven/org.mergedlib/mergedlib/pom.xml": "<project><groupId>org.mergedlib</groupId><artifactId>mergedlib</artifactId>"
        "<version>3.0</version><dependencies><dependency><groupId>net.zqxelsewhere</groupId><artifactId>zqxforeign</artifactId></dependency>"
        "</dependencies></project>",
        "org/mergedlib/Tool.class": make_class("org/mergedlib/Tool", calls=calls)})
    unknown = make_zip({
        "net/zqxunknown/Blob.class": make_class("net/zqxunknown/Blob"), "zqxunkdir/zqxunk.properties": "zqxkey=1\n",
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Title: Zqx title\r\n"
                                "Implementation-Vendor-Id: com.zqxgroup\r\nImplementation-Version: 9.zqxv\r\n\r\n"})
    war = make_zip({
        "WEB-INF/classes/com/zqxgroup/web/ZqxController.class": make_class(
            "com/zqxgroup/web/ZqxController", super_name="javax/servlet/http/HttpServlet", declares=("doGet",), calls=calls,
            strings=("/zqxurl/zqxpath", "zqxtext")),
        "WEB-INF/classes/com/zqxgroup/web/ZqxBroken.class": b"\xca\xfe\xba\xbe\0\0\0\x34\xff\xffzqxjunk",
        "WEB-INF/web.xml": WEB_XML, "WEB-INF/classes/application.properties": "zqx.key=zqxvalue\nserver.port=8080\n",
        "WEB-INF/classes/zqxsub/zqx-conf.yml": "zqxkey: zqxvalue\n", "WEB-INF/classes/zqxsub/zqxhuge.xml": f"<a>{HUGE}</a>",
        "WEB-INF/lib/vulnlib-1.0.0.jar": library(), "WEB-INF/lib/zqxcore-1.0-zqxver.jar": core, "WEB-INF/lib/zqxunk.jar": unknown,
        "WEB-INF/lib/zqxsdk-3.1.jar": vendored, "WEB-INF/lib/zqxmerged.jar": merged,
        "zqxwebdir/zqxapp.js": "/*! zqxapp.js v1.0.0 */ (function(){})()",
        "zqxwebdir/jquery-3.4.1.min.js": "/*! jQuery v3.4.1 */ var jq=1;",
        "zqxwebdir/zqxbundle.js": "(self.webpackChunk=self.webpackChunk||[]).push([[1],{1:function(e,t,n){}}]);" + "x" * 3000
                                  + "\n/*! jQuery v1.9.1 */",
        "META-INF/maven/com.zqxgroup/zqxwarart/pom.properties": "groupId=com.zqxgroup\nartifactId=zqxwarart\nversion=1.0-zqxver\n"})
    boot = make_zip({
        "BOOT-INF/classes/com/zqxgroup/boot/ZqxMain.class": make_class("com/zqxgroup/boot/ZqxMain", calls=calls, declares=("main",)),
        "BOOT-INF/lib/vulnlib-1.0.0.jar": library(), "BOOT-INF/classes/application-zqxprofile.yml": "zqx: 1\n",
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.JarLauncher\r\n"
                                "Start-Class: com.zqxgroup.boot.ZqxMain\r\n\r\n"})
    lock = {"name": "zqxnpm2", "lockfileVersion": 3, "packages": {
        "": {"name": "zqxnpm2", "dependencies": {"zqxmissing2": "^1", "lodash": "^4", "zqxstated": "1"}},
        "node_modules/lodash": {"version": "4.17.4", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz"},
        "node_modules/zqxstated": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/zqxstated/-/zqxstated-1.0.0.tgz"},
        "node_modules/zqxgitdep": {"version": "1.0.0", "resolved": "git+ssh://git@git.zqxhost.example/zqxgitdep.git#abc"},
        "node_modules/@zqxscope/zqxworkspace": {"resolved": "packages/zqxworkspace", "link": True},
        "packages/zqxworkspace": {"name": "@zqxscope/zqxworkspace", "version": "1.0"}}}
    from_git = {"name": "zqxnpm7", "lockfileVersion": 3, "packages": {
        "": {"name": "zqxnpm7", "dependencies": {"zqxgitdep2": "git+https://git.zqxhost.example/zqxgitdep2.git"}},
        "node_modules/zqxgitdep2": {"version": "1.0.0", "resolved": "git+ssh://git@git.zqxhost.example/zqxgitdep2.git#abc",
                                    "dependencies": {"lodash": "4"}},
        "node_modules/lodash": {"version": "4.17.4", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz"}}}
    # From a registry that passes public packages on, from one that has nothing public, and named with --first-party-npm.
    inner = {"name": "zqxnpm6", "lockfileVersion": 3, "packages": {
        "": {"name": "zqxnpm6", "dependencies": {"@zqxinner/zqxui": "1", "zqxinnertool": "2", "@zqxsole/zqxcore": "1", "@zqxours/zqxweb": "3"}},
        **{f"node_modules/{name}": {"version": version, "resolved": f"https://{host}/{name}/-/{name.rpartition('/')[2]}-{version}.tgz",
                                    "dependencies": needs}
           for host, name, version, needs in (
               ("npm.zqxhost.example", "@zqxinner/zqxui", "1.0.0-zqxver", {"zqxinnertool": "2"}),
               ("npm.zqxhost.example", "zqxinnertool", "2.0.0", {"lodash": "4.17.4"}),
               ("npm.zqxhost.example", "lodash", "4.17.4", {}),
               ("zqxsole.zqxhost.example", "@zqxsole/zqxcore", "1.0.0", {"lodash": "4"}),
               ("registry.npmjs.org", "@zqxours/zqxweb", "3.0.0", {"@zqxsole/zqxcore": "1"}))}}}
    files = {
        "zqxtop/zqxsuite.ear": make_zip({"zqxinear.war": war, "lib/zqxearlib.jar": core,
                                         "META-INF/application.xml": "<application><display-name>zqxear</display-name></application>"}),
        "zqxtop/zqxboot.jar": boot, "zqxtop/zqx app/zqx mit leer.war": war,
        # What cannot be opened, or only in part.
        "zqxtop/zqxbroken.zip": b"PK\x03\x04zqxbroken", "zqxtop/zqxbroken.jar": b"PK\x03\x04zqxbroken",
        "zqxtop/zqxbroken.tar.gz": b"\x1f\x8b\x08zqx", "zqxtop/zqxbroken.tar": b"zqx" * 400, "zqxtop/zqxbz.tar.bz2": b"BZh9zqx",
        "zqxtop/zqxpacked.7z": b"7z\xbc\xaf\x27\x1czqx", "zqxtop/zqxpacked.rar": b"Rar!\x1a\x07\x00zqx",
        "zqxtop/zqxlocked.jar": locked_jar(), "zqxtop/zqxcut.war": war[:len(war) // 2], "zqxelectron/zqxapp.asar": b"\x04\0\0\0zqx",
        "zqxtop/zqxnested.zip": make_zip({"zqxn/zqxinner.tar.xz": b"\xfd7zXZ\0zqx", "zqxn/zqxm.war": b"zqx"}),
        "zqxtop/zqxplugin.hpi": core, "zqxtop/zqxadapter.rar": core, "zqxtop/zqxlib.aar": make_zip({"classes.jar": core}),
        "zqxdeep/zqxdeep.zip": nested(core, 12),
        # Projects without what they ask for.
        "zqxjava/zqxmodule/pom.xml": POM.format("zqxmodule"), "zqxjava2/pom.xml": POM.format("zqxsecond"),
        "zqxjava/zqxgradle/build.gradle": "dependencies { implementation 'com.zqxgroup:zqxg:1' }",
        "org/apache/zqxunderpublic/pom.xml": POM.format("zqxup"), "zqxkunden portal (neu), v2; final/pom.xml": POM.format("zqxcomma"),
        "zqxgo/go.mod": "module zqx.example/zqxgomod\n", "zqxphp/composer.json": '{"name": "zqx/zqxphp", "require": {"zqx/zqxlib": "1"}}',
        "zqxruby/Gemfile.lock": "GEM\n  specs:\n    zqxgem (1.0)\n", "zqxrust/Cargo.toml": '[package]\nname="zqxcrate"\n',
        "zqxnet/ZqxNet.csproj": "<Project/>", "zqxnet/zqxnet.deps.json": '{"libraries": {"ZqxNet/1.0": {}}}',
        "zqxpython/requirements.txt": REQUIREMENTS, "zqxpython2/requirements-zqxenv.txt": "zqxunpinned2\n",
        "zqxpython3/pyproject.toml": '[project]\nname="zqxproject"\ndependencies=["zqxdependency>=1","jinja2"]\n',
        "zqxpython4/poetry.lock": '[[package]]\nname = "zqxbad\nversion = \n',
        "zqxpython5/uv.lock": 'version = 1\n[[package]]\nname = "zqxownuv"\nversion = "1.0"\nsource = { editable = "." }\n'
                              'dependencies = [{ name = "zqxgitpackage" }]\n[[package]]\n'
                              'name = "zqxgitpackage"\nversion = "2.0"\nsource = { git = "https://git.zqxhost.example/zqxgitpackage?rev=1" }\n'
                              'dependencies = [{ name = "zqxstated" }]\n[[package]]\nname = "zqxstated"\nversion = "1.0"\n'
                              'source = { registry = "https://pypi.org/simple" }\n',
        # Named with --first-party-pypi, and what is needed by one from a repository.
        "zqxpython8/pyproject.toml": '[tool.poetry]\nname = "zqxpoetry"\n[tool.poetry.dependencies]\nzqxours-web = "^4"\n'
                                     'zqxgitpoetry = { git = "https://git.zqxhost.example/zqxgitpoetry.git" }\n',
        "zqxpython8/poetry.lock": '[[package]]\nname = "zqxours-web"\nversion = "4.0"\n[package.dependencies]\nzqxstated = "*"\n'
                                  '[[package]]\nname = "zqxstated"\nversion = "1.0"\n[package.dependencies]\n"zqxours.more" = "*"\n'
                                  '[[package]]\nname = "zqxgitpoetry"\nversion = "5.0"\n[package.dependencies]\nzqxstated = "*"\n[package.source]\n'
                                  'type = "git"\nurl = "https://git.zqxhost.example/zqxgitpoetry.git"\nreference = "main"\n'
                                  '[[package]]\nname = "zqxours-more"\nversion = "6.0"\n[metadata]\nlock-version = "2.0"\n',
        "zqxpython6/lib/python3.9/site-packages/zqxstated2-1.0.dist-info/METADATA": "Name: zqxstated2\nVersion: 1.0\n",
        "zqxpython6/lib/python3.9/site-packages/zqxbarepackage/__init__.py": "",
        "zqxpython6/usr/lib/python3/dist-packages/zqxdist-1.0.egg-info/PKG-INFO": "Name: zqxdistpackage\nVersion: 1.0\n",
        "zqxnpm/package.json": '{"name": "zqxnpmproject", "dependencies": {"@zqxscope/zqxmissing": "1", "lodash": "4"}}',
        "zqxnpm2/package.json": '{"name": "zqxnpm2", "dependencies": {"zqxmissing2": "^1", "lodash": "^4", "zqxstated": "1",'
                                ' "zqxgitdep": "git+https://git.zqxhost.example/zqxgitdep.git"}}',
        "zqxnpm2/package-lock.json": json.dumps(lock), "zqxnpm3/yarn.lock": "zqxnotalock\n", "zqxnpm4/package-lock.json": "{zqxbad",
        "zqxnpm5/node_modules/zqxstated3/package.json": '{"name": "zqxstated3", "version": "1.0.0"}',
        "zqxnpm7/package-lock.json": json.dumps(from_git),
        # From a registry that is not public.
        "zqxnpm6/package-lock.json": json.dumps(inner), "zqxnpm6/node_modules/@zqxinner/zqxui/package.json":
            '{"name": "@zqxinner/zqxui", "version": "1.0.0-zqxver"}',
        "zqxpython7/uv.lock": 'version = 1\n[[package]]\nname = "zqxinnerpython"\nversion = "3.0"\n'
                              'source = { registry = "https://pypi.zqxhost.example/simple" }\ndependencies = [{ name = "zqxstated" }]\n'
                              '[[package]]\nname = "zqxstated"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n',
        # Loose files.
        "zqxweb/zqxassets/zqxlib-1.2.3.min.js": "/*! zqxlib v1.2.3 */ var z=1;" + "a" * 600,
        "zqxweb/zqxassets/vendor/bootstrap.min.js": "/*! Bootstrap v3.3.1 */ var b=1;" + "a" * 600,
        "zqxconf/conf/zqxserver.xml": "<Server><zqxtag zqxattr='zqxv'/></Server>", "zqxconf/conf/application.yml": "zqx:\n  secret: zqxv\n",
        "zqxconf/conf/zqxhuge.yml": f"a: {HUGE}\n", "zqxconf/bin/zqxstart.sh": START,
        "zqxconf/bin/zqxstart": START, "zqxconf/bin/zqxstart.cmd": START.replace("export", "set"), "zqxconf/bin/zqxstart.ps1": START,
        "zqxconf/bin/zqxstart.vmoptions": START, "zqxconf/conf/jvm.options": START, "zqxconf/.env.production": START, "zqxconf/.env": START,
        "zqxconf/.env.zqxstage": START, "zqxconf/.config/zqxtool.config": "zqxkey = zqxvalue\n",
        "zqxconf/Dockerfile": START, "zqxconf/zqxstart.service": f"[Service]\nUser=zqxuser\nExecStart=/opt/zqx/bin/zqxstart\n{START}",
        "zqxconf/conf/application.yml.example": "zqx:\n  host: zqxdb.zqxhost.example\n", "zqxconf/conf/zqx.policy": START,
        "zqxconf/conf/zqxtool.toml": START, "zqxfar/zqxaway/zqxsettings.json": '{"zqxkey": {"zqxinner": ["zqxvalue"]}}',
        "zqxfar/zqxaway/log4j2.xml.bak": "<Configuration><zqxtag zqxattr='zqxv'>com.zqxgroup.ZqxLog</zqxtag></Configuration>",
        "zqxfar/zqxaway/zqxtable.zqxkind": "zqx", "zqxfar/zqxaway/ZQXNOTES": "zqx",
        "zqxmore/WEB-INF/classes/com/zqxgroup/loose/ZqxLoose.class": make_class("com/zqxgroup/loose/ZqxLoose"),
        "zqxmore/META-INF/maven/com.zqxgroup/zqxloose/pom.properties": "groupId=com.zqxgroup\nartifactId=zqxloose\nversion=2\n",
        "日本zqx/顧客zqx.war": war, "zqxcolon: larger than/requirements.txt": "zqxunpinned3\n",
    }
    return {name: content.encode() if isinstance(content, str) else content for name, content in files.items()}


def tar_with_links(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(f"zqxroot/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, target in (("lib/zqxlinked.jar", "/zqxelsewhere/zqxlinked-1.jar"), ("conf/zqxgone.xml", "/zqxetc/zqxgone.xml"),
                             ("node_modules/zqxlinkedpackage", "../../zqxpackages/zqxlinkedpackage"),
                             ("package-lock.json", "/zqxnowhere/package-lock.json")):
            info = tarfile.TarInfo(f"zqxroot/zqxlinks/{name}")
            info.type, info.linkname = tarfile.SYMTYPE, target
            archive.addfile(info)
    return buffer.getvalue()


# Source code without what is built from it.
SOURCE = {
    "zqxsource/src/com/zqxgroup/zqxsourced/ZqxPay.java": b"package com.zqxgroup.zqxsourced;\nimport com.zqxvendored.zqxpay.ZqxClient;\n"
                                                         b"import org.vulnlib.other.Name;\nclass ZqxPay { }\n",
    "zqxfront/src/zqxpages/ZqxPage.vue": b"<script>\nimport z from '@zqxscope/zqxwidgets'\nimport Vue from 'vue'\n</script>\n"}


def written(shape: str, place, **more: bytes):
    files = delivery() | more
    if shape == "folder":
        folder = place / "zqxdelivery"
        for name, data in files.items():
            if ":" not in name:         # which Windows has in no name
                (folder / name).parent.mkdir(parents=True, exist_ok=True)
                (folder / name).write_bytes(data)
        return folder
    name, data = {
        "zip": lambda: ("zqxdelivery.zip", make_zip(files)), "tar": lambda: ("zqxdelivery.tgz", tar_with_links(files)),
        "image": lambda: ("zqximage.tar", make_image([{f"zqxopt/{name}": data for name, data in files.items()}],
                                                     tag="zqxregistry.example/zqxapp:zqxtag"))}[shape]()
    (place / name).write_bytes(data)
    return place / name


def scanned(place, inputs, online: bool, **kept):
    digest = hashlib.sha1(library()).hexdigest()

    def flawed(method, url, body):
        return {"results": [{"vulns": [{"id": "GHSA-test-0001"}] if (query.get("package") or {}).get("name") in (
            "org.vulnlib:vulnlib", "zqxstated", "lodash") else []} for query in json.loads(body.decode())["queries"]]}

    affected = [{"package": {"ecosystem": ecosystem, "name": name},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}
                for ecosystem, name, fixed in (("Maven", "org.vulnlib:vulnlib", "1.0.1"), ("npm", "zqxstated", "9.0.0"),
                                               ("PyPI", "zqxstated", "9.0"), ("npm", "lodash", "4.17.21"))]
    net = Net(cache_dir=place / "cache", offline=not online, transport=ScriptedTransport({
        "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{digest}  vulnlib-1.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}}, "api.osv.dev/v1/querybatch": flawed,
        "api.osv.dev/v1/vulns/GHSA-test-0001": {
            "id": "GHSA-test-0001", "aliases": [CVE], "summary": "Flaw in org.vulnlib.Parser", "details": "Flaw in org.vulnlib.Parser",
            "affected": affected, "references": [], "database_specific": {"severity": "CRITICAL"}},
        "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
        # As a repository would have them that holds the owner's own.
        **{f"/{name}-1.0-zqxver.pom": POM.format(name).encode() for name in ("zqxcore", "zqxparent")}}))
    out = place / "out"
    options = Options(licenses=online, upgrades=online, keep_code=True, first_party_groups=("net.zqxvendor",), first_party_npm=("@zqxours/",),
                      first_party_pypi=("zqxours-",))
    result = scan(inputs, net, options, log=lambda _: None, code_dir=out / "code", **kept)
    write_all(result, out)
    return out, result


def with_candidate(out, result):
    """A candidate for the components of the application, which no lookup of this test finds."""
    of_maven = [component for component in result["components"] if component["ecosystem"] == "maven"]
    pair = {"cpe": "cpe:2.3:a:vulnlib:vulnlib", "versions": "before 2.0", "conditional": False, "basis": "name", "single_cve_link": False,
            "versions_from": "nvd", "below_listed_lines": False, "cna_product": "vulnlib"}
    link = {"cpe": pair["cpe"], "relocated_by": "org.vulnlib:vulnlib-old", "learned_for": "org.vulnlib:vulnlib", **dict.fromkeys(
        ("shared", "package_cves", "product_same_project", "product_attributed", "project_shared", "project_cves", "packages"), 1)}
    result["candidates"] = {"CVE-2097-1000": {
        "id": "CVE-2097-1000", "status": "Analyzed", "published": "2097-01-01", "modified": None, "disputed": False, "cvss": None,
        "description": "A flaw in vulnlib.", "severity": "HIGH", "cvss_score": 7.5, "cwe": [], "kev_date_added": None, "references": [],
        "fix_refs": [], "affects": {component["purl"]: pair for component in of_maven}}}
    result["candidate_links"] = {component["purl"]: {pair["cpe"]: link} for component in of_maven}
    result["summary"]["candidates"] = {
        "checked": True, "total": 1, "pairs": len(of_maven),
        "components": {"with_link": len(of_maven), "without_link": 0, "not_checked": 0}}
    # An advisory on another module of the project of them all, by a fork's parent POM.
    result["unplaced_advisories"] = [{
        "packages": [{"name": "org.vulnlib:vulnlib-parent", "jar": "pom"}],
        "advisories": [{"id": "CVE-2097-1001", "severity": "HIGH", "kev_date_added": None, "packages": ["org.vulnlib:vulnlib-parent"],
                        "versions": "before 2.0", "delivered_versions": sorted({component["version"] for component in of_maven})}],
        "components": [{"purl": component["purl"], "name": component["name"], "version": component["version"], "same_project": True,
                        "parents": ["com.zqxgroup:zqxparent:1.0-zqxver", "org.vulnlib:vulnlib-parent:1.0.0"]} for component in of_maven]}]
    # A mirror that was asked, and an error with a name in it.
    result["data_sources"]["online"] = {**(result["data_sources"].get("online") or {}), "zqxmirror.example": {"from": "2026-01-01", "to": "2026-01-01"}}
    result["reachability"].setdefault("unreadable_resource_examples", []).append(
        {"file": "zqxdelivery.zip!/zqx.xml", "why": "BadZipFile: zqx-other.xml"})
    (out / "binwitness.json").write_text(json.dumps(result), "utf-8")


def as_jobs(results, out, source):
    """The scan as one that the server did itself, one that failed and one whose record is damaged."""
    shutil.copytree(out, results / "20260101-000000-aaaa")
    for name, code in (("20260101-000000-aaaa", 0), ("20260101-000000-bbbb", 1)):
        (results / name).mkdir(parents=True, exist_ok=True)
        (results / name / "job.json").write_text(json.dumps({
            "id": name, "inputs": [str(source)], "started": "2026-01-01T00:00:00Z", "exit_code": code}), "utf-8")
        (results / name / "scan.log").write_text(f"scanning {source}\nerror: {source}: no space left on zqxdisk\n", "utf-8")
    (results / "20260101-000000-cccc").mkdir()
    (results / "20260101-000000-cccc" / "job.json").write_text("{", "utf-8")


def report_of_another_scanner(result) -> str:
    """Of the components in the result, and of some that are in the delivery and not in the result."""
    named = [f"{'' if component['ecosystem'] == 'maven' else component['ecosystem'] + ':'}{component['name']},{component['version']}"
             for component in result["components"]]
    more = ("com.zqxgroup:zqxother,1.0-zqxver", "npm:@zqxscope/zqxmissing,1", "npm:zqxmissing2,1", "org.vulnlib:vulnlib,2.0-zqxv",
            "org.vulnlib:zqxvulnlib,2.0")
    return "\n".join(["component,version,vulnerability", *(f"{name},{flaw}" for name in (*named, *more)
                                                           for flaw in ("CVE-2098-1000", "zqx-internal 12"))])


def answers(service, out, report) -> list[tuple[str, dict]]:
    """What every tool says, asked also for whatever the others name."""
    given: list[tuple[str, dict]] = []

    def call(tool, *arguments, **named):
        try:
            answer = getattr(service, tool)(*arguments, **named)
        except Refused as refusal:
            answer = {"refused": str(refusal)}
        given.append((tool, answer))
        return answer

    scan_id = call("open_result", str(out))["scan_id"]
    for listed in call("list_scans")["scans"]:
        call("scan_status", listed["scan_id"])
    for tool in ("overview", "list_unidentified", "upgrade_plan", "list_candidates", "review_queue", "list_reviews"):
        call(tool, scan_id)
    components = [entry["purl"] for entry in call("list_components", scan_id, limit=100)["components"]]
    for purl in components:
        call("get_component", scan_id, purl, include_locations=True)
        chain = call("get_chain", scan_id, CVE, purl)
        for step in chain.get("chain") or ():
            for method in call("get_class", scan_id, step["class"]).get("methods") or ():
                call("get_method", scan_id, step["class"], method["name"], method["descriptor"])
    # What is not found, or is more than one, is answered with what there is.
    for part in ("lodash", "org.vulnlib:vulnlib", "vulnlib", "npm", "o", "ui", "web", "@", "pkg:npm/lodash", "pkg:pypi/jinja2@9"):
        call("get_component", scan_id, part)
        call("get_chain", scan_id, CVE, part)
        call("list_components", scan_id, text=part)
        call("record_review", scan_id, CVE, part, "call", "unsure", "It is not known.", [])
    call("get_chain", scan_id, CVE)
    call("get_vulnerability", scan_id, CVE)
    for listed in call("list_candidates", scan_id)["candidates"]:
        call("get_candidate", scan_id, listed["id"])
    resources = []
    while listed := call("list_resources", scan_id, len(resources), 100).get("resources"):
        resources += listed
    for entry in resources:
        # What is listed can be asked for by the name that is shown.
        assert "refused" not in call("read_resource", scan_id, entry["resource"]), entry
    facts = call("get_facts", scan_id).get("facts") or ()
    said = json.dumps([answer for _, answer in given], ensure_ascii=False)
    tokens = sorted(set(re.findall(r"\b[CPJRK][0-9]+(?:\.[a-z]+)?\b|<(?:folder|file)[0-9]+>(?:\.[a-z]+)?", said)))
    for kind in codesearch.KINDS:
        for query in ("org.vulnlib.Parser.parse", "org.vulnlib.Parser", "server.port", "zqx", "e", *tokens[::7]):
            call("search_code", scan_id, kind, query)
        call("search_code", scan_id, kind, "e", "libraries")
    for token in tokens[::3]:
        for tool, arguments in (("get_class", ()), ("read_resource", ()), ("get_component", ()), ("get_method", ("run",))):
            call(tool, scan_id, token, *arguments)
    if service.config.lookup != "local":
        call("crosscheck", scan_id, str(report))
    evidence = [{"fact": facts[0]["id"]}] if facts else [{"search": {"kind": "type", "query": "org.vulnlib.Parser"}, "found": True}]
    for cited in (evidence, [{"file": "pom.xml", "quote": "x"}]):
        for purl in components:
            call("record_review", scan_id, CVE, purl, "call", "yes", "It is called.", cited)
    call("list_reviews", scan_id)
    return given


def marked(value, path=""):
    if isinstance(value, dict):
        for key, inner in value.items():
            if MARK in key.lower():
                yield f"{path}/<key>", key
            yield from marked(inner, f"{path}/{key}")
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from marked(inner, f"{path}[]")
    elif isinstance(value, str) and path not in NOT_THE_DELIVERY:
        for word in re.findall(r"[^\s/!,;:()\"']*zqx[^\s/!,;:()\"']*", value, re.IGNORECASE):
            if not word.lower().startswith(STATED) and f"%2f{STATED}" not in word.lower():
                yield path, word


# As in a real scan, where the name of what was delivered is on no list, and so is no component.
JUDGED = pytest.mark.judged("org.vulnlib:vulnlib", "org.mergedlib:mergedlib")


def advisories_here(tmp_path):
    db = LocalDb(tmp_path / "db")
    advisory = {"id": "GHSA-other", "affected": [{"package": {"ecosystem": "Maven", "name": "org.other:other"}, "versions": ["1.0"]}]}
    db.sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(advisory)})), log=lambda _: None)
    return LocalDb.open(tmp_path / "db")


@pytest.mark.parametrize("shape, online, with_store", [
    ("zip", True, True), pytest.param("folder", False, True, marks=JUDGED), ("image", False, True), ("tar", True, True), ("folder", True, False),
    pytest.param("tar", False, False, marks=JUDGED)])
def test_no_name_of_the_application_is_in_any_answer(shape, online, with_store, tmp_path, monkeypatch, request):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    place = tmp_path / "zqxclient"
    place.mkdir()
    source = written(shape, place, **SOURCE)
    empty = place / "zqxempty"
    empty.mkdir()
    (empty / "zqxnote.txt").write_text("nothing to identify", "utf-8")
    # With advisories to look the application up in, it turns out to be no component of itself.
    is_judged = request.node.get_closest_marker("judged") is not None
    out, result = scanned(place, [source, empty], online, **({"db": advisories_here(tmp_path)} if is_judged else {}))
    assert len(result["warnings"]) >= 25
    for key in ("first_party", "unidentified", "components", "not_covered", "not_read", "missing_dependencies", "source_only", "outside_registry",
                "packed_scripts", "unpinned_requirements", "from_a_folder", "inputs", "kept_back"):
        assert MARK in json.dumps(result[key], ensure_ascii=False).lower(), key
    assert [one["name"] for one in result["applications"]] == (
        ["com.zqxgroup:zqxloose", "com.zqxgroup:zqxwarart"] if is_judged else [])
    report = place / "zqxreport.csv"
    report.write_text(report_of_another_scanner(result), "utf-8")
    with_candidate(out, result)
    if not with_store:
        shutil.rmtree(out / "code")
    results = place / "results"
    as_jobs(results, out, source)
    service = Service(Config(results=results, lookup="auto" if online else "local", code_access="masked", roots=(place,)),
                      net=Net(cache_dir=place / "server-cache", transport=ScriptedTransport({}), offline=True))
    given = answers(service, out, report)

    left = sorted({(tool, *found) for tool, answer in given for found in marked(answer)})
    assert not left

    if with_store and online:
        # A tool that is new has to be asked here as well.
        tools = {name for name, member in vars(Service).items() if callable(member) and not name.startswith("_")}
        assert tools - {tool for tool, answer in given if "refused" not in answer} == {"start_scan"}
    # What anybody may know is still there.
    said = json.dumps([answer for _, answer in given], ensure_ascii=False)
    read = [answer for tool, answer in given if tool == "read_resource" and "refused" not in answer]
    if with_store:
        kept = codestore.CodeStore.open(out)
        starts = [key for key in kept.resources if "zqxtoken" in kept.read_resource_text(key)]
        assert len(starts) == START_FILES and len({answer["resource"] for answer in read}) == len(kept.resources)
    # The versions of the delivery that an advisory is of are called what they are called in the coordinates beside them.
    [row] = [row for tool, answer in given if tool == "list_candidates" for row in answer.get("unplaced_advisories") or ()][:1]
    [advisory] = row["advisories"]
    assert advisory["delivered_versions"] == sorted({component["component"].rpartition("@")[2] for component in row["components"]})
    # Offline, nothing says that the library is a published one.
    library_names = ("pkg:maven/org.vulnlib/vulnlib@1.0.0", "org.vulnlib:vulnlib", "WEB-INF/lib/vulnlib-1.0.0.jar", " > lodash@4.17.4") if online else ()
    parents = [parent for component in result["components"] for file in component["files"] for parent in (file.get("dependencies") or {}).get("also_from", ())]
    assert not online or "com.zqxgroup:zqxparent:1.0-zqxver" in parents
    ways = {step for component in result["components"] for entry in component.get("introduced_by") or () for way in entry["paths"] for step in way["path"]}
    assert not online or ways > {"@zqxinner/zqxui@1.0.0-zqxver", "@zqxsole/zqxcore@1.0.0", "@zqxours/zqxweb@3.0.0", "zqxinnerpython@3.0",
                                 "zqxgitdep2@1.0.0", "zqxgitpackage@2.0", "zqxours-web@4.0", "zqxgitpoetry@5.0"}, ways
    for name in ("pkg:npm/lodash@4.17.4", "/package-lock.json", "/pom.xml", "WEB-INF/lib/", *library_names):
        assert name in said, name


def test_the_name_of_what_was_delivered_is_masked_in_any_text():
    masker = codestore.masker_without_store({"components": [], "first_party": [], "unidentified": [], "inputs": [{"name": "zqx.war"}], "warnings": [],
                                             "applications": [{"purl": "pkg:maven/com.zqxgroup/zqxtill@3.1", "name": "com.zqxgroup:zqxtill", "version": "3.1",
                                                               "why_no_component": "name-not-public", "locations": ["zqx.war!/META-INF/pom.properties"]}]})
    assert MARK not in masker.scrub_text("read from com.zqxgroup:zqxtill and pkg:maven/com.zqxgroup/zqxtill@3.1")


def test_no_name_is_in_what_is_said_of_reviews_that_cite_the_projects_files(tmp_path):
    place = tmp_path / "zqxclient"
    place.mkdir()
    source, kept = written("folder", place), place / "out"
    kept.mkdir()
    out, _ = scanned(place, [source], True, files_dir=kept)

    def serve(access, *roots):
        service = Service(Config(results=place / "results", lookup="local", code_access=access, roots=roots),
                          net=Net(cache_dir=place / "server-cache", transport=ScriptedTransport({}), offline=True))
        return service, service.open_result(str(out))["scan_id"]

    lodash, script = "pkg:npm/lodash@4.17.4", "zqxdelivery/zqxweb/zqxassets/zqxlib-1.2.3.min.js"
    line = {"file": script, "line": 1, "text": (source / script.partition("/")[2]).read_text("utf-8")}
    added = source / "zqxweb" / "zqxadded.js"
    states = set()
    for lose_the_record in (False, True):
        if lose_the_record:
            (kept / "project-files.json").unlink()
        service, scan_id = serve("full", source)
        for aspect, cited in (("call", {"absent": "zqxnowhere"}), ("input", line), ("configuration", {"absent": "zqxnowhere", "in": "zqxdelivery/zqxweb"})):
            shown = service.record_review(scan_id, CVE, lodash, aspect, "yes", "zqxreason", [cited])["review"]["evidence"][0]
            assert ("unconfirmed" in shown) == lose_the_record
        for change in (lambda: None, lambda: added.write_text("zqxnowhere", "utf-8")):
            change()
            for access in ("masked", "none"):
                for roots in ((source,), ()):
                    service, scan_id = serve(access, *roots)
                    given = [("review_queue", service.review_queue(scan_id)), ("get_vulnerability", service.get_vulnerability(scan_id, CVE))]
                    for state in (None, *basis.STATES):
                        given.append(("list_reviews", service.list_reviews(scan_id, evidence_now=state)))
                        states |= {state for _ in given[-1][1]["reviews"]}
                    with pytest.raises(Refused) as refused:
                        service.record_review(scan_id, CVE, lodash, "call", "yes", "zqxreason", [{**line, "text": "zqx other"}])
                    given.append(("record_review", {"refused": str(refused.value)} if access == "masked" else {}))
                    if access == "masked":
                        assert not sorted({(tool, *found) for tool, answer in given for found in marked(answer)})
                    # The result is named by the path that the client gave.
                    said = json.dumps([answer for _, answer in given], ensure_ascii=False).replace(str(out / "binwitness.json"), "")
                    assert str(place) not in said and "zqxreason" not in said
        added.unlink()
    assert states >= {None, "unchanged", "changed", "not_checkable"}


def test_no_name_is_in_what_is_said_of_a_review_where_there_is_no_code_store(tmp_path):
    """Of a component of the application, also when a later scan does not have it any more."""
    out, result = scanned(tmp_path, [written("zip", tmp_path)], True)
    with_candidate(out, result)
    shutil.rmtree(out / "code")
    own = "pkg:maven/com.zqxgroup/zqxcore@1.0-zqxver"
    assert own in result["candidates"]["CVE-2097-1000"]["affects"]
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access="masked"),
                      net=Net(cache_dir=tmp_path / "server-cache", transport=ScriptedTransport({}), offline=True))
    scan_id = service.open_result(str(out))["scan_id"]
    token = service._masker_without_store(scan_id).purls[own]
    recorded = service.record_review(scan_id, "CVE-2097-1000", token, "call", "unsure", "It is not known.", [])
    assert recorded["review"]["component"] == token
    [listed] = service.list_reviews(scan_id)["reviews"]
    assert listed["component"] == token
    del result["candidates"]["CVE-2097-1000"]["affects"][own]
    result["identity"] = "that of another scan"
    result["components"] = [component for component in result["components"] if component["purl"] != own]
    (out / "binwitness.json").write_text(json.dumps(result), "utf-8")
    scan_id = service.open_result(str(out))["scan_id"]
    [listed] = service.list_reviews(scan_id)["reviews"]
    assert listed["component"] and not list(marked([recorded, listed]))


def test_a_store_of_an_older_version_gets_the_names_that_it_has_no_token_for(tmp_path):
    """Those of the deliverer's own npm and Python packages, and the same ones in every session."""
    out, _ = scanned(tmp_path, [written("zip", tmp_path)], True)
    names, index = json.loads((out / "code/names.json").read_text("utf-8")), json.loads((out / "code/index.json").read_text("utf-8"))
    own = [purl for purl in names["purls"] if purl.startswith(("pkg:npm/", "pkg:pypi/"))]
    assert own
    kept = {token: name for name, token in names["purls"].items() if name not in own}
    names["purls"] = {name: token for token, name in kept.items()}
    for held in ("packages", "config_keys"):
        names[held] = {name: token for name, token in names[held].items() if not any(name in purl or name.replace("/", ".") in purl for purl in own)}
    index["format"] = 4
    (out / "code/names.json").write_text(json.dumps(names), "utf-8")
    (out / "code/index.json").write_text(json.dumps(index), "utf-8")
    said = []
    for turn in range(2):
        service = Service(Config(results=tmp_path / f"results{turn}", lookup="local", code_access="masked"),
                          net=Net(cache_dir=tmp_path / "server-cache", transport=ScriptedTransport({}), offline=True))
        scan_id = service.open_result(str(out))["scan_id"]
        said.append({**service.get_component(scan_id, "pkg:npm/lodash@4.17.4", include_locations=True), "scan_id": ""})
        assert not sorted(marked(said[-1])) and any(step.startswith("K") or "/K" in step for step in re.findall(r'"([^"]*)"', json.dumps(said[-1])))
    assert said[0] == said[1]


# ---- the parts ----

def learned(result: dict, **masks) -> masking.Masker:
    masker = masking.Masker(frozenset(), masks.pop("library_packages", frozenset()), **masks)
    masker.places.learn({"components": [], "inputs": [{"name": "acme.zip"}], **result})
    return masker


COMPONENTS = [
    {"purl": "pkg:maven/org.apache.shiro/shiro-core@1.2.4", "name": "org.apache.shiro:shiro-core", "version": "1.2.4", "ecosystem": "maven",
     "files": [{"filename": "shiro-core-1.2.4.jar", "published": "identical", "dependencies": {"declared": ["org.slf4j:slf4j-api"]}}],
     "locations": ["acme.zip!/portal/lib/shiro-core-1.2.4.jar"]},
    {"purl": "pkg:npm/lodash@4.17.4", "name": "lodash", "version": "4.17.4", "ecosystem": "npm",
     "locations": ["acme.zip!/portal/node_modules/lodash", "acme.zip!/portal/js/lodash.min.js", "acme.zip!/portal/js/portal-lodash.js"]}]


def test_a_part_of_a_place_is_shown_only_if_it_is_known_to_be_public():
    masker = learned({"components": COMPONENTS, "first_party": [{"filename": "portal-core.jar",
                                                                "locations": ["acme.zip!/portal/lib/portal-core.jar"]}]})
    shown = masker.scrub_text
    assert shown("acme.zip") == "J1.zip"
    assert shown("acme.zip!/portal/lib/shiro-core-1.2.4.jar") == "J1.zip!/<folder1>/lib/shiro-core-1.2.4.jar"
    assert shown("acme.zip!/portal/node_modules/lodash") == "J1.zip!/<folder1>/node_modules/lodash"
    assert shown("acme.zip!/portal/js/lodash.min.js") == "J1.zip!/<folder1>/js/lodash.min.js"
    # Called after a public package and after something else.
    assert re.fullmatch(r"J1\.zip!/<folder1>/js/<file[0-9]+>\.js", shown("acme.zip!/portal/js/portal-lodash.js"))
    assert shown("acme.zip!/portal/lib/portal-core.jar") == "J1.zip!/<folder1>/lib/J2.jar"
    # What was not in the result has no token of its own, whatever was asked before.
    assert shown("acme.zip!/other/lib/other.jar") == "J1.zip!/<name>/lib/<name>"
    assert shown("acme.zip!/portal/pom.xml") == "J1.zip!/<folder1>/pom.xml"


def test_the_token_of_a_place_can_be_asked_for():
    masker = learned({"components": COMPONENTS})
    for place in (*COMPONENTS[0]["locations"], *COMPONENTS[1]["locations"]):
        assert masker.unscrub_text(masker.scrub_text(place)) == place
    with pytest.raises(masking.UnknownToken):
        masker.unscrub_text("J1.zip!/<folder99>/pom.xml")


def test_a_name_with_spaces_and_commas_is_one_name():
    place = "acme.zip!/kunden portal (neu), v2; final/pom.xml"
    masker = learned({"not_covered": {"Java": [place]}})
    said = masker.places.sentence(f"Java projects found ({place}, acme.zip!/kunden portal (neu), v2; final/ear/pom.xml) without the "
                                  "libraries they ask for")
    assert said.startswith("Java projects found (J1.zip!/<folder1>/pom.xml, J1.zip!/<folder1>/") and "kunden" not in said


@pytest.mark.parametrize("warning, shown", [
    ("acme.zip!/portal/broken.war: cannot open (BadZipFile: File is not a zip file)",
     "J1.zip!/<folder1>/J2.war: cannot open (BadZipFile: File is not a zip file)"),
    ("acme.zip!/portal/bomb.war: expands 1028:1 to 314572800 bytes, skipped as a likely decompression bomb",
     "J1.zip!/<folder1>/J2.war: expands 1028:1 to 314572800 bytes, skipped as a likely decompression bomb"),
    ("acme.zip!/portal/locked.jar: unreadable entries: private/plan.txt: File <ZipInfo filename='private/plan.txt'> is encrypted, "
     "password required for extraction",
     "J1.zip!/<folder1>/J2.jar: unreadable entries: <name>: File <name> filename='<name>'> is encrypted, password required for "
     "extraction"),
    ("1 npm package does not come from the registry but from a repository, or from an archive whose version is not stated (secret-dep "
     "1.0.0; in acme.zip!/portal/package-lock.json): advisories cannot be matched to it, so it is not in this result",
     "1 npm package does not come from the registry but from a repository, or from an archive whose version is not stated (<name> "
     "1.0.0; in J1.zip!/<name>/package-lock.json): advisories cannot be matched to it, so it is not in this result"),
])
def test_a_warning_keeps_what_it_says_and_loses_the_names(warning, shown):
    assert learned({"components": COMPONENTS[:0], "warnings": [warning]}).places.sentence(warning) == shown


def test_the_reasons_that_a_warning_counts_by_are_our_own_words():
    from pathlib import Path

    from binwitness import nvd
    # What is counted is in the table.
    source = Path(nvd.__file__).read_text("utf-8")
    counted = set(re.findall(r'"([a-z]+(?:_[a-z]+)+)"', "\n".join(re.findall(r"left_out\[[^\]]*\]|leave_out\(.*|outcome = .*\n.*", source))))
    assert "sibling_not_told" in counted and counted <= nvd.LEFT_OUT.keys()
    warning = nvd.siblings_left_out({"pairs_left_out": dict.fromkeys(nvd.LEFT_OUT, 3)}, offline=True)
    for start, shown in (("", ""), ("acme.zip!/portal/sibling_portal.war: ", "J1.zip!/<folder1>/J2.war: ")):
        said = start + warning + "; left out portal_not_told 3, acme.zip!/portal/sibling_not_told.xml"
        masked = learned({"components": COMPONENTS[:0], "warnings": [said]}).places.sentence(said)
        assert masked.startswith(shown + warning) and not re.search("acme|portal|sibling_not_told.xml", masked)


def test_a_log_of_a_scan_without_a_result_has_no_names():
    places = masking.Masker(frozenset(), frozenset()).places
    said = places.sentence("error: /home/somebody/clients/acme/acme.zip: No space left on device portal-disk")
    assert not re.search("somebody|clients|acme|portal", said)


@pytest.mark.parametrize("coordinate, shown", [
    ("org.apache.shiro:shiro-core", "org.apache.shiro:shiro-core"),
    ("org.apache.shiro:shiro-core:1.2.4", "org.apache.shiro:shiro-core:1.2.4"),
    ("org.slf4j:slf4j-api", "org.slf4j:slf4j-api"),                 # a published library asks for it
    ("org.apache.shiro:shiro-spring", "org.apache.shiro:K1"),       # its last word is in nothing that is public here
    ("org.apache.shiro:shiro-starter", "org.apache.shiro:shiro-starter"),
    ("org.apache.shiro:shiro-2", "org.apache.shiro:shiro-2"),
    ("org.apache.shiro:portal-core", "org.apache.shiro:K1"),
    ("com.acme.portal:shiro-core", "K1:K2"),
])
def test_a_coordinate_is_shown_only_if_both_parts_are_public(coordinate, shown):
    result = {"components": COMPONENTS, "unidentified": [{"embedded_coordinates": [coordinate]}]}
    masker = learned(result, library_packages=frozenset({"org/apache/shiro"}))
    assert masker.scrub_value(masker.places.coordinate(coordinate)) == shown
    assert masker.places.coordinate("com.acme.other:shiro-other") == "<name>:<name>"


@pytest.mark.parametrize("component, shown", [
    ("org.apache.shiro:shiro-core@1.2.4", "org.apache.shiro:shiro-core@1.2.4"), ("lodash@4.17.4", "lodash@4.17.4"),
    ("lodash@4.17.21", "lodash@4.17.21"), ("lodash@4.17.21-acme", "lodash@<name>"), ("@acme/portal@1.0", "<name>@1.0"),
    ("com.acme.portal:portal-core@1.0-acme", "<name>:<name>@<name>"),
])
def test_a_component_of_another_scanners_report_is_shown_only_if_it_is_public(component, shown):
    masker = learned({"components": COMPONENTS}, library_packages=frozenset({"org/apache/shiro"}))
    finding = {"component": component, "id": "CVE-2024-1", "class": "lookup-failed", "detail": "https://repo.example/com/acme/portal/"}
    assert masker.places.reported(finding) == {**finding, "component": shown, "detail": ""}
    assert [masker.places.reported({**finding, "id": flaw})["id"] for flaw in ("XVE-2023-9", "acme 12")] == ["XVE-2023-9", "<name>"]


def test_a_step_of_a_chain_says_where_a_class_is_named_without_the_folders_of_the_application():
    how = 'is named in acme.zip!/portal/lib/shiro-core-1.2.4.jar!/META-INF/services/portal.Spi, which it reads by the name "x"'
    masker = learned({"components": COMPONENTS, "vulnerabilities": {CVE: {"affects": {"x": {"reachability": {"chain": [{"how": how}]}}}}}})
    assert not any("named" in name for name in (*masker.places.names, *masker.jars))
    assert masker.scrub_text("acme.zip!/portal/lib/shiro-core-1.2.4.jar!/META-INF/services/java.sql.Driver").endswith(
        "J1.zip!/<folder1>/lib/shiro-core-1.2.4.jar!/META-INF/services/java.sql.Driver")
    assert "portal" not in masker.scrub_text(how)


def test_the_host_of_a_mirror_is_not_shown():
    sources = {"online": {"repo.acme.example": {"from": "2026-01-01"}, "repo1.maven.org": {}}, "local": None}
    assert public_sources(sources) == {"online": {"<mirror1>": {"from": "2026-01-01"}, "repo1.maven.org": {}}, "local": None}


def test_the_tokens_do_not_depend_on_what_was_asked_before(tmp_path):
    result = {"components": COMPONENTS, "inputs": [{"name": "acme.zip"}],
              "unidentified": [{"filename": "a b.jar", "locations": ["acme.zip!/x/a b.jar", "acme.zip!/y/z/a b.jar"]}]}
    first, second = codestore.masker_without_store(result), codestore.masker_without_store(result)
    first.scrub_text("acme.zip!/never/seen/folder/and.jar")
    first.places.sentence("some words of never-seen.jar")
    texts = ("acme.zip!/x/a b.jar", "acme.zip!/y/z/a b.jar", "acme.zip!/portal/js/portal-lodash.js")
    assert [first.scrub_text(text) for text in texts] == [second.scrub_text(text) for text in reversed(texts)][::-1]


LIBRARIES = frozenset({"org/apache/shiro", "org/slf4j"})
BABEL = {"purl": "pkg:npm/%40babel/core@7.0.0", "name": "@babel/core", "version": "7.0.0", "ecosystem": "npm",
         "locations": ["acme.zip!/package-lock.json"]}
JINJA = {"purl": "pkg:pypi/jinja2@2.0", "name": "jinja2", "version": "2.0", "ecosystem": "pypi", "locations": ["acme.zip!/requirements.txt"]}


@pytest.mark.parametrize("place, shown", [
    # A package is public in the folder where packages are, and only if the result has it.
    ("node_modules/@babel/core/index.js", "node_modules/@babel/core/index.js"),
    ("node_modules/@acme/internal/index.js", "node_modules/<folder1>/<folder2>/index.js"),
    ("node_modules/acme-internal/index.js", "node_modules/<folder1>/index.js"),
    ("site-packages/Jinja2-2.0.dist-info/METADATA", "site-packages/Jinja2-2.0.dist-info/METADATA"),
    ("site-packages/jinja2/index.html", "site-packages/jinja2/index.html"),
    ("site-packages/acme-2.0.dist-info/METADATA", "site-packages/<folder1>/METADATA"),
    ("site-packages/jinja2-2.0+acme.dist-info/METADATA", "site-packages/<folder1>/METADATA"),
    ("x/jinja2/index.html", "x/<folder1>/index.html"),
    # Words that any build has do not make a name public.
    ("js/common.bundle.js", "js/<file1>.js"),
    # A class and a package have the token that they have in the code.
    ("WEB-INF/classes/com/acme/Login.class", "WEB-INF/classes/C1.class"),
    ("WEB-INF/classes/com/acme/x.html", "WEB-INF/classes/P1/<file1>.html"),
    ("WEB-INF/classes/portal/index.html", "WEB-INF/classes/P2/index.html"),
    ("x/portal/index.html", "x/<folder1>/index.html"),
    ("x/org/apache/shiro/index.html", "x/org/apache/shiro/index.html"),
    ("x/shiro/index.html", "x/<folder1>/index.html"),
    ("x/junit/index.html", "x/<folder1>/index.html"),
    # A resource has the one that read_resource takes.
    ("WEB-INF/portal/a.xml", "R1.xml"),
    ("lib/acme.war!", "lib/J2.war!"),
])
def test_each_part_of_a_place(place, shown):
    place, shown = (f"acme.zip!/{text}".replace("!/x/", "!/lib/") for text in (place, shown))
    script = {**COMPONENTS[1], "locations": [place] if place.endswith(".bundle.js") else []}
    masker = learned({"components": [script, BABEL, JINJA], "x": [place]}, library_packages=LIBRARIES | {"junit"},
                     classes={"com/acme/Login": "C1"}, packages={"com/acme": "P1", "portal": "P2"},
                     resources={"WEB-INF/portal/a.xml": "R1.xml"})
    assert masker.places.place(place) == shown.replace("acme.zip", "J1.zip")


def test_a_place_that_is_the_application_is_a_folder():
    assert learned({"applications": [{"application": "acme.zip!/portal"}]}).scrub_text("acme.zip!/portal") == "J1.zip!/<folder1>"


def test_a_unit_of_the_code_store_has_a_token_if_the_result_does_not_name_it():
    masker = masking.Masker(frozenset(), frozenset())
    masker.places.learn({"inputs": [{"name": "acme.zip"}]}, ["acme.zip!/portal/lib/portal-core.jar"])
    assert masker.scrub_text("acme.zip!/portal/lib/portal-core.jar") == "J1.zip!/<folder1>/lib/J2.jar"


def test_a_place_in_the_result_may_begin_with_a_jar_that_has_a_space():
    assert re.fullmatch(r"J[12]\.jar!/conf/<file1>\.txt", learned({"x": ["kunden portal.jar!/conf/plan.txt"]}).scrub_text(
        "kunden portal.jar!/conf/plan.txt"))


def test_a_reason_is_no_name():
    masker = learned({"unreadable_resource_examples": [{"file": "acme.zip!/x.xml", "why": "larger than all of acme.war"}]})
    assert list(masker.jars) == ["acme.zip"]


def test_what_a_file_asks_for_is_public_only_if_the_file_is():
    of_another = {**COMPONENTS[0], "files": [{"filename": "shiro-core-1.2.4.jar", "published": "different",
                                              "dependencies": {"declared": ["com.acme.portal:portal-core"]}}]}
    assert not learned({"components": [of_another]}).places.shows_coordinate("com.acme.portal:portal-core")


def test_a_jar_may_be_called_after_more_than_one_library():
    located = {**COMPONENTS[0], "locations": ["acme.zip!/lib/slf4j-shiro-core.jar"]}
    assert learned({"components": [located]}).scrub_text("acme.zip!/lib/slf4j-shiro-core.jar") == "J1.zip!/lib/slf4j-shiro-core.jar"


@pytest.mark.parametrize("text, shown", [
    # Words around a place stay, and so does a jar that is not of this delivery.
    ("acme.zip!/portal/lib/portal-core.jar: larger than 512 MiB", "J1.zip!/<folder1>/lib/J2.jar: larger than 512 MiB"),
    ("Fixed in the file of shiro-all.jar!/META-INF/x", "Fixed in the file of shiro-all.jar!/META-INF/x"),
    # A client begins its reason with the token of a place, or with a jar that is public.
    ("J1.zip!/<folder1>/lib/J2.jar holds no call of it", "J1.zip!/<folder1>/lib/J2.jar holds no call of it"),
    ("shiro-core-1.2.4.jar!/org is not what decides it", "shiro-core-1.2.4.jar!/org is not what decides it"),
    ("shiro-all.jar", "shiro-all.jar"),
    # A word is a folder or a file only where it is written as one.
    ("The portal and its plan of portal/x", "The portal and its plan of <folder1>/x"),
    ("See secret-plan.txt.", "See <file4>.txt."),
    ("org/apache/shiro/portal/Foo", "org/apache/shiro/portal/Foo"),
])
def test_what_else_a_text_says_stays(text, shown):
    result = {"components": COMPONENTS[:1], "x": ["acme.zip!/portal/lib/portal-core.jar", "acme.zip!/portal/portal", "acme.zip!/portal/plan",
                                                  "acme.zip!/portal/shiro/plan", "acme.zip!/portal/secret-plan.txt"]}
    masker = learned(result, library_packages=LIBRARIES | {"org/apache/shiro/portal"})
    assert masker.scrub_text(text) == shown


@pytest.mark.parametrize("said", [
    "lodash@4.17.4", "lodash", "org.apache.shiro:shiro-core", "repo1.maven.org", "pkg:npm/lodash@4.17.4", "pkg:npm/%40babel/core@7.0.0",
    "pkg:maven/org.apache.shiro/shiro-core@1.2.4"])
def test_a_warning_shows_a_public_name(said):
    assert learned({"components": [*COMPONENTS, BABEL]}).places.sentence(f"could not read {said}, as it is not readable") == \
        f"could not read {said}, as it is not readable"


def test_a_name_that_is_a_word_of_a_sentence_is_shown_in_no_other_place():
    """A layer "that is not there" is what binwitness says; "there" alone can be a package."""
    places = learned({"components": COMPONENTS}).places
    assert places.sentence("image.tar: names 2 layers that are not there").endswith("names 2 layers that are not there")
    assert places.sentence("could not read there") == "could not read <name>"


@pytest.mark.parametrize("said", ["acme@4.17.4", "acme", "org.apache.shiro:acme", "repo.acme.example", "pkg:npm/acme@4.17.4",
                                  "pkg:npm/%40acme/core@7.0.0", "pkg:maven/com.acme/portal@1.2.4", "pkg:maven/org.apache.shiro/acme@1"])
def test_a_warning_shows_no_other_name(said):
    assert "acme" not in learned({"components": [*COMPONENTS, BABEL]}).places.sentence(f"could not read {said}, as it is not there")


def test_a_place_in_brackets_in_a_warning_may_have_a_space():
    masker = learned({"x": ["acme.zip!/kunden portal/package-lock.json"]})
    assert masker.places.sentence("1 npm package (in acme.zip!/kunden portal/package-lock.json)") == \
        "1 npm package (in J1.zip!/<folder1>/package-lock.json)"
    assert masker.places._place_in("in acme.zip!/kunden portal/package-lock.json and 3 more") == "acme.zip!/kunden portal/package-lock.json"


def test_the_version_of_a_public_component_is_shown_however_it_is_written():
    jetty = {**COMPONENTS[0], "version": "9.4.53.v20231009"}
    reported = learned({"components": [jetty]}, library_packages=LIBRARIES).places.reported_component
    assert reported("org.apache.shiro:shiro-core@9.4.53.v20231009") == "org.apache.shiro:shiro-core@9.4.53.v20231009"
    assert reported("org.apache.shiro:shiro-core@9.4.53.acme") == "org.apache.shiro:shiro-core@<name>"


def test_a_place_is_masked_where_it_is_a_key_and_taken_back_where_it_is_asked_for():
    masker = learned({"components": COMPONENTS})
    assert masker.scrub_value({"acme.zip!/portal/pom.xml": 1, "files": 2}) == {"J1.zip!/<folder1>/pom.xml": 1, "files": 2}
    assert ("portal", "<folder1>") in masker.collect_unscrubbed_pairs(["see <folder1>/pom.xml"])
    assert masker.names_private("the file portal/pom.xml") and not masker.names_private("the file lib/pom.xml")


def test_a_reason_for_not_naming_a_jar_has_no_coordinate_of_the_application():
    masker = learned({"components": COMPONENTS})
    assert _scrub_unidentified_reason("it embeds org.apache.shiro:shiro-core:1.2.4 and com.acme.other:thing:1.0", masker) == \
        "it embeds org.apache.shiro:shiro-core:1.2.4 and <masked>"


def test_without_a_code_store_the_application_is_what_the_result_says_it_is():
    unverified = {**COMPONENTS[0], "purl": "pkg:maven/com.acme/portal@1", "name": "com.acme:portal",
                  "files": [{"filename": "portal.jar", "published": None}]}
    result = {"inputs": [{"name": "clients/acme.zip"}], "components": [COMPONENTS[0], unverified],
              "first_party": [{"filename": "shiro-core.jar"}], "unidentified": [{"filename": "lodash.jar"}]}
    assert codestore._own_names(result, {"shiro-core-1.2.4.jar"}) == (
        {"acme.zip", "shiro-core.jar", "lodash.jar"}, {"pkg:maven/com.acme/portal@1"})
    masker = codestore.masker_without_store(result)
    assert masker.purls.keys() == {"pkg:maven/com.acme/portal@1"} and {"shiro-core.jar", "lodash.jar"} <= masker.jars.keys()
    # What is merged into a jar is public if the jar is.
    for host, own in (("portal.jar", True), ("shiro-core-1.2.4.jar", False)):
        merged = {"purl": "pkg:maven/com.acme/merged@1", "name": "com.acme:merged", "version": "1", "ecosystem": "maven", "contained_in": [host]}
        masker = codestore.masker_without_store({**result, "components": [*result["components"], merged]})
        assert (merged["purl"] in masker.purls) is own


def saved(folder, name):
    """A scan of one jar in ``acme.zip``, in ``folder`` without a code store, as if the input had been called ``name``."""
    source = folder.parent / "acme.zip"
    source.write_bytes(make_zip({"portal/portal.jar": make_zip({"com/acme/Portal.class": make_class("com/acme/Portal")})}))
    result = scan([source], Net(cache_dir=folder.parent / "cache", offline=True), Options(), log=lambda _: None)
    write_all(json.loads(json.dumps(result).replace("acme.zip", name)), folder)


def test_a_new_scan_into_the_same_directory_has_its_own_names(tmp_path):
    service = Service(Config(results=tmp_path, code_access="masked", roots=(tmp_path,)))
    for at, name in enumerate(("acme.zip", "demo.zip"), 1):
        saved(tmp_path / "out", name)
        # The two are of one size, and may be written within one tick of the clock.
        os.utime(tmp_path / "out" / "binwitness.json", (at, at))
        scan_id = service.open_result(str(tmp_path / "out"))["scan_id"]
        shown = service._masker_without_store(scan_id).scrub_text(f"{name}!/portal/portal.jar")
        assert re.fullmatch(r"J[12]\.zip!/<folder1>/J[12]\.jar", shown)


def test_an_own_name_that_is_guessed_is_replaced_where_there_is_no_code_store_too(tmp_path):
    service = Service(Config(results=tmp_path, code_access="masked", roots=(tmp_path,)))
    saved(tmp_path / "out", "acme.zip")
    typed = service._typed(service.open_result(str(tmp_path / "out"))["scan_id"], None)
    assert typed.taken("lodash.js") == "lodash.js" and "portal" not in typed.taken("portal.jar")


def test_an_input_is_called_the_same_in_the_list_of_scans(tmp_path):
    service = Service(Config(results=tmp_path, code_access="masked"))
    # An image has slashes of its own.
    for scan_id, name in (("20260101-000000-aaaa", "acme.zip"), ("20260101-000000-bbbb", "<registry.acme.example/portal:1>")):
        saved(tmp_path / scan_id, name)
        (tmp_path / scan_id / "job.json").write_text(json.dumps({"id": scan_id}), "utf-8")
        [listed] = [scan["inputs"] for scan in service.list_scans()["scans"] if scan["scan_id"] == scan_id]
        assert listed == [entry["name"] for entry in service.overview(scan_id)["inputs"]] and "acme" not in listed[0] != "<name>"
