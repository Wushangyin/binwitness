"""What a script says of itself in the comments at its top: ``jQuery JavaScript Library v1.9.1``.

It is what an author wrote, in any words, so nothing here is taken for a fact: whoever reads it asks npm whether there is
such a release, and whether that has the file.
"""
from __future__ import annotations

import posixpath
import re
import unicodedata
from collections.abc import Iterator
from typing import NamedTuple

TOP_SIZE = 4096
MAX_NAMES = 12
MAX_LINE = 1000


class Said(NamedTuple):
    """One comment's word on what the script is."""
    name: str       # as it is written, "" where only a version is told
    version: str
    is_heading: bool = False                # the name is of another line than the version, and may be no name at all
    repositories: tuple[str, ...] = ()      # what the repositories are called that the comment gives the address of
    has_others: bool = False                # whether the comment tells of further libraries, each with its version


_COMMENT = re.compile(r"\s*(?:/\*(?P<block>.*?)(?:\*/|\Z)|(?P<lines>//[^\n]*(?:\n[ \t]*//[^\n]*)*)|[;\ufeff]"
                      # A bundler writes what a module needs above the module's own comment.
                      r"|import\b[^;\"'(]{0,2000}(?P<quote>[\"'])[^\"'\n]{1,500}(?P=quote))", re.S)
# What is put before each line of a comment, and around a heading.
_FRAME = re.compile(r"^[\s*!/#=+~|\u2500-\u257f-]+|[\s*=+~|\u2500-\u257f-]+$")
_NUMBER = r"\d{1,4}\.\d{1,4}(?:\.\d{1,8})?(?:[-+.]?[0-9A-Za-z][0-9A-Za-z.+-]{0,40})?(?: (?:alpha|beta|rc|pre)\b[-. ]?\d*)?"
# "either version 2.1 of the License, or (at your option) any later version"
_OF_A_LICENSE = r"(?![0-9A-Za-z]|\s+(?:of|or)\b)"
_BEFORE = r"(?:version|ver\.?|v\.?|release|rev\.?)"
# "jQuery v@1.8.0" is over the minified release of that number.
_VERSION = rf"(?:v@|{_BEFORE}\s*[:=]?\s*)?(?P<version>(?<![\w.]){_NUMBER}|(?<=[vV]){_NUMBER})"
# "@license AngularJS v1.6.9", "@name Foo": the tag is no part of the name.
_TAG = re.compile(r"^@(?P<tag>\w+)\b[:：\s]*")
_NAMING_TAGS = {"license", "preserve", "name", "overview", "fileoverview", "file", "module", "project", "package", "title", "summary",
                "class", "namespace", "plugin", "library", "lic", "licence", "cc_on", "projectname", "product"}
_NAMED = re.compile(rf"^(?P<name>[^\d\s@(\[{{<\"'].{{0,70}}?|\d[\w-]*[A-Za-z].{{0,60}}?)[\s,:=|(–—_-]*?(?<![\w.]){_VERSION}(?![\w.]*[/@]){_OF_A_LICENSE}", re.I)
_ALONE = re.compile(rf"^(?:@?{_BEFORE}\s*[:：=]?\s*)[\"']?v?(?P<version>{_NUMBER})(?![\w/@]|\.\w){_OF_A_LICENSE}", re.I)
_BARE = re.compile(r"^(?P<version>\d{1,4}\.\d{1,4}\.\d{1,8}[\w.+-]*)(?:\s*\(.*)?$")
_ADDRESS = re.compile(r"[(<]?(?:https?:)?//\S+|\bwww\.\S+", re.I)
# "lunr - http://lunrjs.com - A bit like Solr, but much smaller - 2.3.9"
_AT_THE_END = re.compile(rf"^(?P<name>\w[\w.-]*) [-–—] .+ [-–—] v?(?P<version>{_NUMBER})$", re.I)
# What follows a line of only this is of what the script was made of, or has in it.
_OTHERS_FROM_HERE = re.compile(r"^(?:\w+ )?\(?(?:(?:is |was )?(?:based|built) (?:up)?on|contains|includes?|including|inspired by|credits?|"
                               r"third[- ]party\b.*|dependencies|requires?)\)?\s*[:：]?$", re.I)
# "https://opensource.org/licenses/OSL-3.0": the number is of the page.
_PAGE = re.compile(r"((?:https?://|\bwww\.)[\w.-]+)/\S*\d\.\d\S*", re.I)
_REPOSITORY = re.compile(r"(?:\b(?:github|gitlab|bitbucket|gitee)\.(?:com|org)[/:][\w.-]+|\b[\w-]+\.github\.io)/(?P<name>[\w.-]*\w)", re.I)
# A line that says what the script was made of, or needs, has the address of that.
_FROM_OTHERS = re.compile(r"\b(?:based|requires?|depends|fork\w*|includes?|ported|inspired|thanks|see|uses?|modified)\b", re.I)
# "Name: Foo Editor", in a comment that has a line for everything.
_LABEL = re.compile(r"^(?:name|title|project|plugin|library|script|module|package|product)\s*(?::\s+|：\s*)(?=\S)", re.I)
# A line that starts like this tells of something else: what the script needs, was made with or goes with.
_OF_OTHERS = re.compile(r"^(?:requires?|required|needs?|depends?|dependenc\w*|includes?|including|compatible|works?|tested|based|built|build|"
                        r"generated|compiled|created|uses?|using|supports?|supported|since|from|for|with|under|licen[cs]ed?|released|"
                        r"copyright|\(c\)|©|see|and|or|in|as|to|on|by|if|this|these|it|is|was|when|only|also|note|fix(?:e[sd])?|modified|changed?\w*|"
                        r"updated?|added|removed|date|author\w*|http|www|ie|internet explorer|ecma\w*|es\d|node\w*|chrome|firefox|safari|opera|"
                        r"deprecated|thanks|ported|represents|versions?|revision|\$|"
                        r"apache license|mit|gpl|lgpl|gnu|bsd|mozilla public|creative commons)\b", re.I)
_NOT_A_NAME = re.compile(r"\b(?:licen[cs]e\w*|copyright|requires?|compatible|or later|or newer|or higher|depends|based on|support\w*|basis|"
                         r"[al]?gpl|mpl|afl|osl|cddl|epl|eupl)\b|\b(?:apache|bsd|artistic|cc[ -]by\S*)$|[;{}=<>$@]", re.I)
# What says of what kind something is, and is in no package's name.
_KINDS = {"javascript", "js", "library", "lib", "plugin", "plug-in", "framework", "core", "the", "a", "an", "source", "code", "file", "build",
          "script", "module", "component", "widget", "official", "version", "packaged"}
# What npm has under another name than the library goes by, or than its file is called.
_ON_NPM = {"adminlte": "admin-lte", "anime": "animejs", "autocomplete": "devbridge-autocomplete", "blockui": "block-ui",
           "bootstrapconfirmation": "bootstrap-confirmation2", "bootstrapdatetimepicker": "eonasdan-bootstrap-datetimepicker",
           "bootstrapdialog": "bootstrap3-dialog",
           "canvastoblob": "blueimp-canvas-to-blob", "chosen": "chosen-js", "circleprogress": "jquery-circle-progress",
           "clockpicker": "jquery-clockpicker", "colorbox": "jquery-colorbox", "contextmenu": "jquery-contextmenu",
           "countdown": "jquery-countdown", "countto": "jquery-countto", "crossfilter": "crossfilter2",
           "datatables": "datatables.net", "ember": "ember-source",
           "fileupload": "blueimp-file-upload", "hammer": "hammerjs", "holder": "holderjs",
           "hoverintent": "jquery-hoverintent", "isotope": "isotope-layout", "jqgrid": "free-jqgrid",
           "jcrop": "jquery-jcrop", "knob": "jquery-knob", "lightbox": "lightbox2", "loadimage": "blueimp-load-image",
           "mask": "jquery-mask-plugin", "masonry": "masonry-layout", "matchheight": "jquery-match-height", "materialize": "materialize-css",
           "mcustomscrollbar": "malihu-custom-scrollbar-plugin", "md5": "blueimp-md5",
           "minicolors": "@claviska/jquery-minicolors",
           "pace": "pace-progress", "popper": "popper.js", "qtip": "qtip2", "querybuilder": "jQuery-QueryBuilder", "raty": "raty-js",
           "semantic": "semantic-ui-css", "semanticui": "semantic-ui-css",
           "slick": "slick-carousel", "socketio": "socket.io-client", "sortable": "sortablejs",
           "sparkline": "jquery-sparkline", "spin": "spin.js", "steps": "jquery-steps", "timepickeraddon": "jquery-ui-timepicker-addon",
           "tmpl": "blueimp-tmpl", "toast": "jquery-toast-plugin",
           "touchpunch": "jquery-ui-touch-punch", "uitouchpunch": "jquery-ui-touch-punch",
           "unobtrusiveajax": "jquery-ajax-unobtrusive",
           "validateunobtrusive": "jquery-validation-unobtrusive", "velocity": "velocity-animate", "wow": "wowjs",
           "ztree": "@ztree/ztree_v3", "ztreecore": "@ztree/ztree_v3", "ztreeall": "@ztree/ztree_v3"}
# A second one, beside the one of its own name.
_ALSO_ON_NPM = {"fancybox": "@fancyapps/fancybox", "jqueryui": "jquery-ui-dist", "openlayers": "ol"}
# Libraries that write above each of their files what part of them it is. npm has packages with names of that kind that are
# somebody else's, or nobody's. The versions are the library's own: "jQuery UI Spinner 1.20" and "bootstrap-modal.js v2.2.5" are not.
_PARTS = {
    "jquery-ui": (re.compile(
        r"jquery[ .-]ui[ .:-]+(?:effects?(?:[ .-]\w+)?|accordion|autocomplete|button|checkboxradio|controlgroup|core|:?data|datepicker|dialog|"
        r"disable selection|draggable|droppable|focusable|form|form reset mixin|keycode|labels|menu|mouse|position|progressbar|resizable|"
        r"scroll parent|selectable|selectmenu|slider|sortable|spinner|tabbable|tabs|tooltip|unique id|widget)(?:\.js)?", re.I),
        re.compile(r"1\.(?:[5-9]|1[0-4])(?!\d)")),
    "bootstrap": (re.compile(
        r"bootstrap(?:-|:? )(?:affix|alert|button|carousel|collapse|dropdown|modal|offcanvas|popover|scrollspy|tab|toast|tooltip|transition|"
        r"typeahead)\.js", re.I),
        re.compile(r"2\.(?:0\.[0-4]|1\.[01]|2\.[0-2]|3\.[0-2])(?!\d)|3\.[0-4]\.\d(?!\d)|[45]\.\d\.\d(?!\d)")),
}
_FILE_VERSION = re.compile(r"[-._@]?v?\d+(?:\.\d+)+(?:[-.](?:rc|beta|alpha|pre)[.\d]*)?", re.I)
# What is written over a script that is given to others.
_FOR_OTHERS = re.compile(r"licen[cs]e|copyright|\(c\)|©|public domain|\b(?:mit|bsd|[al]?gpl)\b|\b\w+://|\bwww\.", re.I)
_BUILD_OF = re.compile(r"(?:[-._](?:min|pack|packed|prod|production|dev|development|debug|src|source|umd|esm|cjs|amd|iife|slim|full|all|bundle|pkgd|packaged|"
                       r"patched|modified|edited|custom|customi[sz]ed))+$", re.I)


def said(data: bytes) -> list[Said]:
    """What the comments before the first statement say, each comment once: above a library's own may be one that somebody
    added."""
    found = []
    for body in _comments(data):
        if told := list(_of_comment(body)):
            others = {plain(each.name) for each in told[1:] if not each.is_heading} - {plain(told[0].name), ""}
            found.append(told[0]._replace(repositories=_repositories(body), has_others=bool(others)))
    return list(dict.fromkeys(found))


def _repositories(body: str) -> tuple[str, ...]:
    lines = [line for line in _its_own(body) if not _FROM_OTHERS.search(line)]
    found = [match["name"].removesuffix(".git") for line in lines for match in _REPOSITORY.finditer(line)]
    return tuple(dict.fromkeys(found))[:2]


def _its_own(body: str) -> list[str]:
    """The lines of a comment, up to where it tells of others."""
    lines = [_FRAME.sub("", " ".join(line[:MAX_LINE].split())) for line in body.split("\n")]
    return lines[:next((number for number, line in enumerate(lines) if _OTHERS_FROM_HERE.match(line)), len(lines))]


def is_for_others(data: bytes) -> bool:
    """Whether the comments name a license, an owner or a page. A project's own updates.js has a version and none of these."""
    return any(_FOR_OTHERS.search(body) for body in _comments(data))


def _comments(data: bytes) -> list[str]:
    text = data[:TOP_SIZE].decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    found, at = [], 0
    while match := _COMMENT.match(text, at):
        at = match.end()
        found.append(match["block"] if match["block"] is not None else match["lines"] or "")
    return found


def _of_comment(body: str) -> Iterator[Said]:
    heading, waits, tagged = "", False, ""
    # Whether the line before is one of running text, which this one goes on with: "... CONDITIONS OF ANY / KIND, either".
    long = False
    for line in _its_own(body):
        tag = _TAG.match(line)
        kind = tag["tag"].lower() if tag else ""
        rest = _PAGE.sub(r"\1", line[tag.end():].strip() if tag else line)
        if kind == "version" or not tag and (alone := _ALONE.match(line)):
            number = re.match(rf"(?:{_BEFORE}\s*[:=]?\s*)?v?(?P<version>{_NUMBER})", rest, re.I) if tag else alone
            if number:
                yield Said(tagged or heading, _trimmed(number["version"]), True)
            waits = kind == "version" and not rest
            continue
        if not line or tag and kind not in _NAMING_TAGS:
            long = False
            continue
        if waits and (bare := _BARE.match(line)):
            yield Said(tagged or heading, _trimmed(bare["version"]), True)
        waits = False
        if label := _LABEL.match(rest):
            kind, rest = "name", rest[label.end():]
        continues, long = long, len(line.split()) > 7
        if _OF_OTHERS.match(rest):
            continue
        if (named := _NAMED.match(rest)) and not _is_a_setting(named):
            if (name := _name(named["name"])) is not None:
                yield Said(name, _trimmed(named["version"]))
            elif not re.search("[a-z]", named["name"], re.I):       # The last line of a drawing.
                yield Said(tagged or heading, _trimmed(named["version"]), True)
        elif at_the_end := _AT_THE_END.match(rest):
            yield Said(at_the_end["name"], _trimmed(at_the_end["version"]))
        if kind in ("name", "module", "project", "projectname", "package", "product"):
            tagged = _before_more(rest)
        elif not heading and not continues:
            heading = _before_more(rest)


def _before_more(line: str) -> str:
    """The name in a line that goes on with what the thing does."""
    return _name(re.split(r"\s+[-–—|,:(<]|[,:：(]\s|\.\s|<?https?:", line)[0]) or ""


def _is_a_setting(named: re.Match) -> bool:
    """"amount: 1.5", among the options that a plugin has."""
    between = named.string[named.end("name"):named.start("version")]
    return ":" in between and not re.search("[a-z]", between, re.I) and named["version"].count(".") < 2


def _trimmed(version: str) -> str:
    return version.rstrip(".-+")


def _name(text: str) -> str | None:
    """None where it is no name. An address says whose the script is as well ("https://d3js.org v5.16.0", "https://mths.be/he")."""
    without = " ".join(_ADDRESS.sub(" ", text).split())
    if not without and (address := re.match(r"https?://(?:www\.)?([\w.-]+)(?:/\S*?([\w.-]+)/?(?=\s|$))?", text)):
        without = address[2] or address[1]
    without = without.strip(" ,:;|-–—(\"'`")
    if len(without.split()) > 6 or _NOT_A_NAME.search(without) or not re.search(r"[A-Za-z]", without) or (
            without.count("(") != without.count(")")):
        return None
    return without


def part_of(said: Said) -> str | None:
    """The library that a script is a part of by what it says: "jQuery UI Dialog 1.7.2" is of jquery-ui 1.7.2."""
    for library, (parts, releases) in _PARTS.items():
        # Another bootstrap-modal.js has the numbers 2.2.0 to 2.2.6.
        if parts.fullmatch(said.name) and releases.match(said.version) and not (
                said.name.lower() == "bootstrap-modal.js" and said.version.startswith("2.2")):
            return library
    return None


def versions(version: str) -> list[str]:
    """How npm may have a version that somebody wrote: "3.51.0-2014.06.20", "2.9.7+5g5ho" and "1.9"."""
    number = re.match(r"\d+\.\d+(?:\.\d+)?", version)[0]
    # What a build was to put the number in place of.
    if not number.strip("0."):
        return []
    whole = version.partition("+")[0]
    if re.fullmatch(r"\d+\.\d+\.\d+[-.](?:19|20)\d\d[-.]?\d\d[-.]?\d\d", whole):
        whole = number
    return [whole] if whole.count(".") > 1 else [f"{whole}.0"] if whole == number else []


def plain(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def stem(location: str) -> str:
    """A script's name without what says which build and release it is, or that somebody changed it: "jquery-1.9.1.min.js"
    and "jquery-patched.js" are "jquery"."""
    name = re.sub(r"\.[cm]?js$", "", posixpath.basename(location).lower())
    name = _FILE_VERSION.sub("", name)
    return _BUILD_OF.sub("", name) or name


def names_said(said_name: str, is_a_sentence: bool = False) -> list[str]:
    """The packages that a comment's words may mean, the likeliest first. Of a sentence ("Updates for the settings page")
    the beginning is no name."""
    unaccented = unicodedata.normalize("NFKD", said_name).encode("ascii", "ignore").decode()
    words, telling = _words(unaccented)
    found = _joined(telling)
    if not is_a_sentence and (first := _before_more(unaccented)) and first != unaccented:
        found += _joined(_words(first)[1])
    # Cropper.js and Cropper are two libraries of one author, the first is cropperjs. Pace.js is pace-js, Glide.js @glidejs/glide.
    of_js = [name.removesuffix(".js") for name in found if re.fullmatch(r"[a-z0-9-]+\.js", name)]
    found += [each for name in of_js for each in (f"{name}js", f"{name}-js", f"@{name}js/{name}")]
    found += [re.sub(r"\.?js$", "", name) for name in found] + [name.replace("_", "-") for name in found]
    if "for" in telling[1:] and not is_a_sentence:      # "Foo Plugin for jQuery"
        found += _joined(telling[:telling.index("for")])
    found += _joined([word for word in telling if word != "jquery"]) + _joined(words)
    # "FileSaver.js", "printThis"
    found += _joined(_words(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", re.sub(r"\.js\b", "", unaccented)))[1])[:1]
    return [name for name in dict.fromkeys(found) if re.fullmatch(r"(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]{0,80}", name)]


def _words(name: str) -> tuple[list[str], list[str]]:
    """The words of a name, and those of them that are not of what kind it is."""
    words = [word.strip("'\"`,:;()[]") for word in name.lower().split()]
    words = [word for word in words if word and word not in ("-", "|", "&")]
    return words, [word for word in words if word not in _KINDS and word.strip(".") not in _KINDS]


def _joined(words: list[str]) -> list[str]:
    return ["-".join(words), ".".join(words), "".join(words)] if words else []


def names(said: Said, location: str, is_for_others: bool = True) -> list[str]:
    """Those, and the ones that the repository's name and the script's own may mean where the words are of the same. A line of
    text above a version is a sentence as often as a name: that a word of it is the script's name says little of a script that
    is not given to others."""
    if library := part_of(said):
        return [library]
    repositories = [name for repository in said.repositories for name in (repository.lower(), repository)]
    if not said.name:
        return list(dict.fromkeys(repositories))
    found, own = names_said(said.name, said.is_heading and not is_for_others), stem(location)
    of_the_file = []
    # "AngularJS v1.8.3" is over angular-sanitize.js as well.
    is_part = any(own.startswith((f"{name}-", f"{name}.")) for name in found)
    if (not found or is_part or is_alike(said.name, own)) and (is_for_others or not said.is_heading):
        of_the_file = [own, own.replace(".", "-"), re.sub(r"^jquery[.-](?=...)", "", own),
                       re.sub(r"^datatables\.(?=...)", "datatables.net-", own)]
    keys = [key for name in [*found[:6], own] for key in _keys(name)]
    known, second = ([names[key] for key in keys if key in names] for names in (_ON_NPM, _ALSO_ON_NPM))
    likely = [*known, *found[:1], *second, *found[1:3], *repositories, *of_the_file, *found[3:]]
    return [name for name in dict.fromkeys(likely) if len(name) > 1][:MAX_NAMES]


def _keys(name: str) -> list[str]:
    whole = plain(re.sub(r"\.?js$", "", name))
    return list(dict.fromkeys([whole, whole.removeprefix("jquery")]))


def known_as(name: str) -> list[str]:
    """What npm is known to have the library of a name as."""
    return [_ON_NPM[key] for key in _keys(name) if key in _ON_NPM]


def names_by_the_file(location: str, version: str) -> list[str]:
    """The packages that a script may be of by nothing but its own name and the version it states. A project numbers its own
    stats.js 1.0 as well, and npm has something of every short name in such a version."""
    own, parts = stem(location), [int(part) for part in re.findall(r"\d+", version)[:3]]
    if len(parts) < 3 or not any(parts[1:]) or sum(parts) < 3:
        return known_as(own) if len(parts) > 2 and re.search("[.-]", own) else []
    if not re.fullmatch(r"[a-z0-9][\w.-]{1,60}", own):
        return []
    return list(dict.fromkeys([*known_as(own), own, own.replace(".", "-"), f"{own}.js", f"{own}js"]))


def is_alike(said_name: str, own: str) -> bool:
    """Whether the words are of what the script is called: "Datepicker for Bootstrap" and bootstrap-datepicker.js."""
    words = {plain(word) for word in re.split(r"[\s./_-]+", said_name)} - {""}
    parts = {plain(part) for part in re.split(r"[._-]+", own)} - {"", "jquery", "js", "datatables"}
    said_whole, own_whole = plain(said_name), plain(own)
    if not own_whole or not said_whole:
        return False
    return (own_whole in said_whole or said_whole in own_whole and len(said_whole) > 2
            or bool(parts) and all(any(part in word or word in part and len(word) > 3 for word in words) for part in parts))
