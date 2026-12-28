"""A report in two languages: what has to be the same in both, cell by cell."""
import re
from collections import Counter, defaultdict
from html.parser import HTMLParser

BLOCKS = {"title", "body", "h1", "h2", "h3", "h4", "p", "td", "th", "li", "dt", "dd"}
# What a page in Chinese says in English besides names: the words of a scan or of an advisory, marked as theirs.
ORIGINAL = "扫描记录原文："
_FIGURE = re.compile(r"[A-Za-z0-9_$][A-Za-z0-9_.:/@$+\-,!=]*")
_MORE_PLACES = re.compile(r" (?:and ([\d,]+) more places?|及另外 ([\d,]+) 处)$")


class Cells(HTMLParser):
    """``elements``: each with its attributes, but for the language of the page and the names of the columns, which are in ``columns``.
    ``blocks``: the text of each paragraph and cell, and beside it what is in a type of its own there."""

    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.elements, self.blocks, self.columns, self.open = [], [], [], []
        self.feed(page)
        self.close()
        assert not self.open

    def handle_starttag(self, tag, attributes):
        self.elements.append((tag, [one for one in attributes if one[0] not in ("lang", "data-column")]))
        self.columns += [value for name, value in attributes if name == "data-column"]
        if tag == "meta":
            return
        if tag in BLOCKS or not self.open:
            self.blocks.append(([], []))
            self.open.append((tag, self.blocks[-1]))
        else:
            self.open.append((tag, self.open[-1][1]))
        if tag == "code":
            self.open[-1][1][1].append("")

    def handle_endtag(self, tag):
        assert self.open.pop()[0] == tag

    def handle_data(self, data):
        tags = [tag for tag, _ in self.open]
        if tags and "style" not in tags:
            text, codes = self.open[-1][1]
            if "code" in tags:
                codes[-1] += data
            else:
                text.append(data)


def figures(text):
    """What has a digit in it: numbers, dates, versions, identifiers."""
    return Counter(one.strip(".,:!-") for one in _FIGURE.findall(text) if re.search(r"\d", one))


def differences(english, chinese):
    """What the one page has and the other has not, the wording apart. Empty where they say the same."""
    one, other = Cells(english), Cells(chinese)
    found = [("elements", a, b) for a, b in zip(one.elements, other.elements) if a != b][:3]
    if (len(one.elements), len(one.blocks)) != (len(other.elements), len(other.blocks)):
        return [*found, ("as many", len(one.elements), len(other.elements))]
    for (text, codes), (its_text, its_codes) in zip(one.blocks, other.blocks):
        text, its_text = "".join(text), "".join(its_text)
        if [_MORE_PLACES.sub(r" + \1\2", code) for code in codes] != [_MORE_PLACES.sub(r" + \1\2", code) for code in its_codes]:
            found.append(("names", codes, its_codes))
        here, there = figures(text), figures(its_text)
        # Where the words of an earlier version are added to what is known by a code, so are the figures in them.
        if here - there or there - here - figures(its_text.partition(ORIGINAL)[2]):
            found.append(("figures", text, its_text))
        if bool(text.strip()) != bool(its_text.strip()):
            found.append(("text", text, its_text))
    names = defaultdict(set)
    for column, its_column in zip(one.columns, other.columns):
        names[column].add(its_column)
    if any(len(called) != 1 for called in names.values()) or len({min(called) for called in names.values()}) < len(names):
        found.append(("columns", dict(names)))
    return found
