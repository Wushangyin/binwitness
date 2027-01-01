"""Sentences that can be said in more than one language. English is in the code, whole, where it is said; what a sentence is in
another language is in one table of that language (see :mod:`binwitness.chinese`), and one that is missing there is an error, never a
sentence in English.

A sentence of :func:`said` or :func:`coded` is English text like any other, and knows what it was made of besides, so that a
:class:`Language` can say it anew. What a scan writes into its result has a code too, which stays the same where the English is worded
anew: the result keeps the English, and beside it what it was made of."""
from __future__ import annotations

import html
import re
import string
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import cache
from typing import Any

# One template, or two: for one of what ``n`` counts, and for any other number of them.
Template = str | tuple[str, str]
CODED = "_coded"
# The fields of a result that hold a sentence of the scan's.
SENTENCES = ("reason", "method", "not_checked", "targets_from", "text")


# ---- what goes into a page ---------------------------------------------------------------------------

class Shown(str):
    """Ready to be shown: said in the language of the page, or as it is on purpose, as a name or an advisory's text."""


class Markup(Shown):
    """What was made here. Any other text is escaped on its way into an element."""


# Unicode's property Default_Ignorable_Code_Point, which Python has no name for: what is not drawn. Those that turn the text around
# (Bidi_Control) are all among them.
_NOT_DRAWN = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")
_CHOOSES_A_SHAPE = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def visible(text: str) -> str:
    """What has no shape of its own, or turns the text around it, as what it is: a file name can hold it to look like another."""
    if not text.isascii():
        text = _NOT_DRAWN.sub(lambda match: match[0] if _has_shapes(text[match.start() - 1:match.start()], match[0]) else _by_number(match[0]), text)
    if text.isprintable():
        return text
    return "".join(_by_number(c) if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") else c for c in text)


def lines_shown(lines: Iterable[str]) -> str:
    """Lines for a terminal or a log. A name within one of them must not end it: what follows would be a line of its own, which a CI job
    may take for a command."""
    return "\n".join(map(visible, lines))


def _has_shapes(letter: str, chosen_by: str) -> bool:
    """Whether what is not drawn is a part of how something is written: many Chinese letters and signs have more than one shape, those of an
    alphabet with capitals and the marks on them do not."""
    return bool(letter) and _CHOOSES_A_SHAPE.match(chosen_by) is not None and not letter.isascii() and letter.lower() == letter.upper() \
        and not unicodedata.category(letter).startswith("M") and not _NOT_DRAWN.match(letter)


def _by_number(letter: str) -> str:
    return f"\\u{ord(letter):04x}" if ord(letter) < 0x10000 else f"\\U{ord(letter):08x}"


def escaped(content) -> str:
    return content if isinstance(content, Markup) else html.escape(visible(str(content)))


# ---- sentences that know what they are made of -------------------------------------------------------

class Said(str):
    template: Template
    values: dict[str, Any]
    code: str | None
    sense: str | None


class Several(str):
    """What stands beside each other. A part that is text and nothing else is a name, and the same in any language."""
    parts: tuple[str, ...]
    between: str


class Stored(str):
    """A sentence out of a result. ``made_of``: what the result says that it was made of, if it does. ``likely``: what this version would
    say by the other fields beside it, the likeliest first, where the result does not."""
    made_of: Any
    likely: tuple[Said, ...]


def said(template: Template, /, sense: str | None = None, **values) -> Said:
    """``values``: a list is written with commas; text that is no sentence of this module is a name, or somebody else's words.
    ``sense``: what it says here, where the same English says something else elsewhere, and another language has two words for them."""
    sentence = Said(_fill(_form(template, values), values, ", "))
    sentence.template, sentence.values, sentence.code, sentence.sense = template, values, None, sense
    return sentence


def coded(code: str, template: Template, /, **values) -> Said:
    """For what goes into a result, itself or as a part of another."""
    sentence = said(template, **values)
    sentence.code = code
    return sentence


def beside(parts: Iterable[str], between: str = "; ") -> Several:
    kept = tuple(one for part in parts for one in (part.parts if isinstance(part, Several) and part.between == between else (part,)))
    several = Several(between.join(kept))
    several.parts, several.between = kept, between
    return several


def first_few(names: Sequence[str], few: int = 3) -> str:
    if len(names) <= few:
        return beside(names, ", ")
    return and_more(names[:few], len(names) - few)


def and_more(names: Sequence[str], number: int) -> str:
    return coded("first-few", "{names} and {n} more", names=beside(names, ", "), n=number)


def stored(entry: Mapping, field: str, likely: Iterable[Said] = ()) -> Stored:
    return _stored(entry[field], entry.get(field + CODED), tuple(likely))


def _stored(text: str, made_of, likely: tuple[Said, ...] = ()) -> Stored:
    sentence = Stored(text)
    sentence.made_of, sentence.likely = made_of, likely
    return sentence


def stored_list(entry: Mapping, field: str, likely: Mapping[str, Said] | None = None) -> list[Stored]:
    """For a field with several sentences. ``likely``: by the English of one, what it was made of."""
    made_of = entry.get(field + CODED)
    if not isinstance(made_of, list) or len(made_of) != len(entry[field]):
        made_of = [None] * len(entry[field])
    return [_stored(text, one, (likely[text],) if likely and text in likely else ()) for text, one in zip(entry[field], made_of)]


def stored_parts(entries: Iterable[Mapping], field: str, likely: Mapping[str, Said] | None = None) -> Several:
    """What the entries say in a field, where each can have several sentences; what more than one of them says is there once."""
    parts: dict[str, Any] = {}
    for entry in entries:
        apart, made_of = entry[field].split("; "), entry.get(field + CODED)
        made_of = made_of if isinstance(made_of, list) else [made_of]
        if made_of == [None]:
            made_of = made_of * len(apart)
        elif len(made_of) != len(apart):        # a name in it has a semicolon
            apart, made_of = [entry[field]], [made_of]
        for text, one in zip(apart, made_of):
            parts.setdefault(text, one)
    return beside(_stored(text, one, (likely[text],) if likely and text in likely else ()) for text, one in parts.items())


def sentences_of(result: dict) -> Iterator[tuple[dict, str]]:
    """Each sentence of the scan's own in a result: what has it, and under which name."""
    entries = [*result["unidentified"], *(evidence for item in result["components"] for evidence in item["evidence"]),
               *(why for one in result.get("products") or () for why in (one.get("upgrade") or {}).get("why_remaining") or ()),
               *(affected["reachability"] for finding in result["vulnerabilities"].values() for affected in finding["affects"].values()
                 if affected.get("reachability"))]
    for block in [*(item["upgrade"] for item in result["components"] if item.get("upgrade")), *(result.get("upgrade_families") or ())]:
        entries += [block, *block["caveats"]]
    if candidates := result["summary"].get("candidates"):
        entries.append(candidates)
    # Of what was not analysed a result has had the code from the start.
    yield from ((entry, field) for entry in entries for field in SENTENCES
                if entry.get(field) and not (field == "reason" and "reason_code" in entry))
    yield result, "warnings"


def add_codes(result: dict) -> None:
    """Puts beside each sentence of a scan's what it was made of."""
    for entry, field in list(sentences_of(result)):
        if made_of := _made_of(entry[field]):
            entry[field + CODED] = made_of


def without_codes(value):
    """A result with nothing in it but what is said in English, once: what has to hide a name need not look for it in two places. A
    package can have a name that ends like such a field."""
    if isinstance(value, dict):
        for field in [field for field, what in value.items() if field.endswith(CODED) and field.removesuffix(CODED) in value and _has_a_code(what)]:
            del value[field]
    for one in value.values() if isinstance(value, dict) else value:
        if isinstance(one, (dict, list)):
            without_codes(one)
    return value


def _has_a_code(made_of) -> bool:
    return any(map(_has_a_code, made_of)) if isinstance(made_of, list) else isinstance(made_of, dict) and isinstance(made_of.get("code"), str)


def _made_of(sentence) -> dict | list | None:
    if isinstance(sentence, Said):
        return {"code": sentence.code, **({"values": {name: _in_json(value) for name, value in sentence.values.items()}} if sentence.values else {})
                } if sentence.code else _without_a_code(sentence)
    if isinstance(sentence, Several) or isinstance(sentence, list) and any(isinstance(one, Said) for one in sentence):
        return [_in_json(part) for part in (sentence.parts if isinstance(sentence, Several) else sentence)]
    return None


def _without_a_code(sentence: Said) -> None:
    """It is kept in English alone. The tests let none through."""


def _in_json(value):
    """A list is one of sentences or of names. What is written between those where it is another word than between such is beside them."""
    made_of = _made_of(value) or ([_in_json(one) for one in value] if isinstance(value, (list, tuple)) else value)
    if isinstance(value, Several) and value.between != _between(made_of):
        return {"parts": made_of, "between": value.between}
    return made_of


def _between(parts: list) -> str:
    return "; " if any(isinstance(one, dict) for one in parts) else ", "


# ---- a language --------------------------------------------------------------------------------------

class Language:
    """``texts``: what an English template (of two, that for many) is in the language, or a template and the sense it has; None: English
    itself. ``by_code``: for the codes of what a scan says, that in English and in the language. A language has two templates where that
    for one names no number and that for more does, or the other way round."""

    def __init__(self, tag: str, texts: Mapping[str | tuple[str, str], Template] | None = None, by_code: Mapping[str, tuple[str, Template]] | None = None):
        self.tag, self.texts, self.by_code = tag, texts, by_code or {}
        self._whole = {english: text for english, text in self.by_code.values() if "{" not in english and isinstance(text, str)}

    def __call__(self, sentence: Template, /, sense: str | None = None, **values) -> Shown:
        """What :func:`said` and the like gave, or a template with its values. It is markup where one of these is, and the rest of it is
        escaped then."""
        if self.texts is None:
            return Shown(sentence) if isinstance(sentence, (Said, Several, Stored)) else _fill(_form(sentence, values), values, ", ")
        if isinstance(sentence, (Said, Several, Stored)):
            return self._word(sentence)
        return self._fill(self.texts[_key(sentence, sense)], values)

    def part(self, text: str) -> Shown:
        """What can be a sentence of this module, and a name as well."""
        return self(text) if isinstance(text, (Said, Several, Stored)) else text if isinstance(text, Shown) else Shown(text)

    def joined(self, parts: Iterable, between: str = ", ") -> Shown:
        worded = [self._value(part) for part in parts]
        if self.texts is None:
            return _join(worded, between)
        put = escaped if (markup := any(isinstance(part, Markup) for part in worded)) else str
        pieces = [piece for part in worded for piece in ((put(self.texts[between]), True), (put(part), False))][1:]
        return Markup(_spaced(pieces)) if markup else Shown(_spaced(pieces))

    def opening(self, text: str) -> Shown:
        """With the capital that the first word of a sentence has in English."""
        whole = self.part(text)
        return Shown(f"{whole[0].upper()}{whole[1:]}") if self.texts is None and not isinstance(whole, Markup) else whole

    def sentence(self, text: str) -> Shown:
        """What can be a part of a sentence, as one of its own."""
        return self("{text}.", text=self.opening(text))

    def _word(self, sentence: Said | Several | Stored) -> Shown:
        if isinstance(sentence, Several):
            return self.joined(self._told(sentence), sentence.between)
        if isinstance(sentence, Said):
            return self._fill(self.by_code[sentence.code][1] if sentence.code else self.texts[_key(sentence.template, sentence.sense)], sentence.values)
        return self._known(sentence) or self._in_other_words(sentence) or self("in the words of the scan: {text}", text=str(sentence))

    def _told(self, several: Several) -> Iterator[str]:
        """Its parts, of which those that can only be cited are cited together."""
        cited: list[str] = []
        for part in several.parts:
            if isinstance(part, Stored) and not (self._known(part) or self._in_other_words(part)):
                cited.append(part)
                continue
            if cited:
                yield _stored(several.between.join(cited), None)
                cited = []
            yield part
        if cited:
            yield _stored(several.between.join(cited), None)

    def _known(self, sentence: Stored) -> Shown | None:
        """What is said to be the same as the English of a result, which can be of a version that wrote no code for it."""
        if self._stands_in(str(sentence), sentence.made_of) and (worded := self._out_of_json(sentence.made_of)) is not None:
            return worded
        for likely in sentence.likely:
            if str(likely) == str(sentence):
                return self(likely)
        return Shown(whole) if (whole := self._whole.get(str(sentence))) else None

    def _in_other_words(self, sentence: Stored) -> Shown | None:
        """An earlier version said the same in English that is not that of this one, or more than its code says."""
        if not sentence.likely or not self._stands_in(str(sentence), _made_of(sentence.likely[0])):
            return None
        return self("{text} (in the words of the scan: {original})", text=sentence.likely[0], original=str(sentence))

    def _stands_in(self, text: str, made_of) -> bool:
        """Whether the names and the numbers that a sentence is made of are in its English. A result can have been changed by hand, and
        what was taken out of a sentence is not to come back in another language."""
        if isinstance(made_of, list):
            return all(self._stands_in(text, one) for one in made_of)
        if not isinstance(made_of, dict):
            return made_of is None or str(made_of) in text
        if "code" not in made_of:
            return self._stands_in(text, made_of.get("parts"))
        values, (english, _) = made_of.get("values"), self.by_code.get(str(made_of["code"]), ("", ""))
        return not values or isinstance(values, dict) and all(
            self._stands_in(text, value) if not isinstance(value := values[name], (int, float)) else
            value == 1 or re.search(rf"(?<!\d){re.escape(format(value, spec))}(?!\d)", text)      # that for one can name no number
            for _, _, name, spec in _parsed(english) if name in values)

    def _value(self, value):
        if isinstance(value, (Said, Several, Stored)):
            return self(value)
        return self.joined(value) if isinstance(value, (list, tuple)) else value

    def _fill(self, template: Template, values: Mapping) -> Shown:
        return _fill(_form(template, values), {name: self._value(value) for name, value in values.items()}, "", _spaced)

    def _out_of_json(self, made_of) -> Shown | None:
        """None where a code in it, or the values of one, are none that this version knows: a result can be of a later one."""
        if isinstance(made_of, list) and made_of:
            parts = [self._out_of_json(one) for one in made_of]
            return None if None in parts else self.joined(parts, "; ")
        if not isinstance(made_of, dict) or not isinstance(made_of.get("code"), str) or made_of["code"] not in self.by_code:
            return None
        values = {}
        for name, value in stated.items() if isinstance(stated := made_of.get("values") or {}, dict) else ():
            if isinstance(value, dict) and "parts" in value:
                value = self._parts_out_of_json(value)
            elif isinstance(value, dict) or isinstance(value, list) and any(isinstance(one, dict) for one in value):
                value = self._out_of_json(value)
            if value is None:
                return None
            values[name] = value
        try:
            return self._fill(self.by_code[made_of["code"]][1], values)
        except (KeyError, ValueError, IndexError, TypeError):
            return None


    def _parts_out_of_json(self, several: dict) -> Shown | None:
        parts, between = several["parts"], several.get("between")
        if not isinstance(parts, list) or not isinstance(between, str) or between not in self.texts:
            return None
        told = [self._out_of_json(one) if isinstance(one, dict) else one for one in parts]
        return None if None in told else self.joined(told, between)


def _key(template: Template, sense: str | None) -> str | tuple[str, str]:
    text = template if isinstance(template, str) else template[1]
    return (text, sense) if sense else text


def _form(template: Template, values: Mapping) -> str:
    return template if isinstance(template, str) else template[0 if values["n"] == 1 else 1]


def _fill(text: str, values: Mapping, comma: str, put_together: Callable[[list[tuple[str, bool]]], str] | None = None) -> Shown:
    if not values and "{" not in text:
        return Shown(text)
    values = {name: _join(value, comma) if isinstance(value, (list, tuple)) else value for name, value in values.items()}
    markup = any(isinstance(value, Markup) for value in values.values())
    if not markup and put_together is None:
        return Shown(text.format(**values))
    parts: list[tuple[str, bool]] = []
    for literal, as_markup, name, spec in _parsed(text):
        parts.append((as_markup if markup else literal, True))
        if name is not None:
            value = values[name] if isinstance(values[name], Markup) else format(values[name], spec)
            parts.append((escaped(value) if markup else value, False))
    whole = put_together(parts) if put_together else "".join(part for part, _ in parts)
    return Markup(whole) if markup else Shown(whole)


@cache
def _parsed(text: str) -> tuple[tuple[str, str, str | None, str], ...]:
    return tuple((literal, escaped(literal), name, spec or "") for literal, name, spec, _ in string.Formatter().parse(text))


def _spaced(parts: list[tuple[str, bool]]) -> str:
    """Text of wide and of narrow letters, with one space where the two meet and none beside a wide mark. ``parts``: with whether they are
    of the template, since the spaces of a value are its own."""
    whole: list[str] = []
    earlier, was_ours = "", True        # earlier: the last letter of all but the last of the whole, which can be nothing but tags
    for part, ours in parts:
        if not part:
            continue
        if whole:
            before, after = whole[-1].rstrip(" ") if was_ours else whole[-1], part.lstrip(" ") if ours else part
            left, right = _TAGS_AT_THE_END.sub("", before)[-1:] or earlier, _TAGS_AT_THE_START.sub("", after)[:2]
            wide = _is_wide(left), _is_wide(right[:1])
            if any(wide):
                narrow = right[:1] if wide[0] else left
                # A name can begin with a mark, as .NET does.
                stays = narrow in _MARKS_THAT_STAY and not (before != whole[-1] and right[:1] == "." and right[1:].isalnum())
                whole[-1], part = before, (" " if not all(wide) and not _is_wide_mark(left if wide[0] else right[:1]) and narrow.isprintable()
                                           and not stays else "") + after
            earlier = _TAGS_AT_THE_END.sub("", whole[-1])[-1:] or earlier
        whole.append(part)
        was_ours = ours
    return "".join(whole)


_TAGS_AT_THE_END, _TAGS_AT_THE_START = re.compile(r"(?:</?\w[^<>]*>)+$"), re.compile(r"^(?:</?\w[^<>]*>)+")
_MARKS_THAT_STAY = frozenset(" ,.;:!?)]}%")


def _is_wide(letter: str) -> bool:
    return bool(letter) and (unicodedata.east_asian_width(letter) in ("W", "F") or letter in _WIDE_AT_TIMES)


def _is_wide_mark(letter: str) -> bool:
    return not letter.isalnum()


_WIDE_AT_TIMES = "“”‘’…—"


def _join(parts: Sequence, between: str) -> Shown:
    if any(isinstance(part, Markup) for part in parts):
        return Markup(escaped(between).join(map(escaped, parts)))
    return Shown(between.join(map(str, parts)))


ENGLISH = Language("en")
