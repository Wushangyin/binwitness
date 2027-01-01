"""The names of what a zip holds.

A zip says of a name that it is UTF-8, or has it in UTF-8 in a field beside, or says nothing: what macOS packs is UTF-8 and is
not marked, what Windows packs is in the encoding of the machine. Python reads the last as code page 437, and heeds the field
from some releases of 3.12 on only. A delivery would then have another result on another Python, and folders whose names nobody
can read in all of them. The names are labels, and no evidence of what a file is; but what is left out, and what a later scan is
compared with, goes by them, so that they are to be the same wherever a zip is read."""
from __future__ import annotations

import codecs
import re
import struct
import unicodedata
import zlib
from collections.abc import Iterator, Sequence
from contextlib import suppress
from functools import lru_cache

MARKED_AS_UTF_8 = 0x800
FIELD = 0x7075

# What Windows packs in, by how often a delivery comes from there.
OF_MACHINES = ("gbk", "cp950", "cp932", "cp949", "cp437", "cp850", "cp1252", "cp866", "cp1251", "cp852", "cp1250", "cp1253", "cp737", "cp1254",
                "cp857", "cp1255", "cp862", "cp1256", "cp1257", "cp775", "cp1258", "cp874", "gb18030", "utf-8", "ascii")
# Those of them in which the second byte of a letter can be that of a backslash.
_OF_TWO_BYTES = ("gbk", "cp950", "cp932", "cp949", "gb18030")
_OF_CODE_PAGE_437 = frozenset(bytes(range(0x80, 0x100)).decode("cp437"))
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")
_LETTER = re.compile("[^\0-\x7f]")
_BACKSLASH = re.compile(r"\\")
# Python writes two letters as the same bytes in code page 932, and reads the first of each pair for them.
_ALSO = str.maketrans("～－∥￠￡￢", "〜−‖¢£¬")
_TWO_UNITS = re.compile("[\U00010000-\U0010ffff]")
_UNDERSCORE = "binwitness.underscore"
codecs.register_error(_UNDERSCORE, lambda error: ("_" * (error.end - error.start), error.end))


def read(entries: Sequence[tuple[bytes, int, bytes]]) -> tuple[list[str], int]:
    """The name of each entry, from its bytes, its flags and its extra fields; and how many were read as GBK though nothing says so.
    A name ends where it has a zero byte, as zipfile has it."""
    plain = [(raw.decode("utf-8", "replace") if flags & MARKED_AS_UTF_8 else raw.decode("cp437")).partition("\0")[0] for raw, flags, _ in entries]
    names, unsaid = list(plain), []
    for at, (raw, flags, extra) in enumerate(entries):
        if flags & MARKED_AS_UTF_8:
            continue
        if (told := _in_the_field(raw, extra)) is not None:
            names[at] = told
        elif not raw.isascii():
            unsaid.append(at)
    encoding = encoding_of({entries[at][0] for at in unsaid})
    for at in unsaid if encoding else ():
        names[at] = entries[at][0].decode(encoding).partition("\0")[0]
    if names == plain:
        return plain, 0
    # Two files that the zip keeps apart must not become one, of which the other would not be read.
    before: dict[str, str] = {}
    for name, was in zip(names, plain):
        if before.setdefault(_path(name), _path(was)) != _path(was):
            return plain, 0
    return names, len(unsaid) if encoding == "gbk" else 0


def _path(name: str) -> str:
    return name.replace("\\", "/").rstrip("/")


def field_is_broken(raw: bytes, data: bytes) -> bool:
    """Whether the Pythons that heed the field refuse the whole zip over what is in it."""
    if len(data) < 5:
        return True
    try:
        if data[0] == 1 and int.from_bytes(data[1:5], "little") == zlib.crc32(raw):
            data[5:].decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _in_the_field(raw: bytes, extra: bytes) -> str | None:
    """The name in UTF-8 beside the other, where it is the same name. Whoever packed the zip can write anything there, and a
    jar called __MACOSX/a.jar in it would not be looked at: only what the other could not hold may differ."""
    return next((name for name in beside(raw, extra) if not _CONTROL.search(name) and raw in _written(name)), None)


def beside(raw: bytes, extra: bytes) -> Iterator[str]:
    """The names in UTF-8 that are beside the other, right or not: some Pythons take the last of them."""
    at = 0
    while at + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, at)
        data = extra[at + 4:at + 4 + size]
        at += 4 + size
        if kind != FIELD or len(data) != size or size <= 5 or data[0] != 1 or int.from_bytes(data[1:5], "little") != zlib.crc32(raw):
            continue
        with suppress(UnicodeDecodeError):
            yield data[5:].decode("utf-8")


def _written(name: str) -> Iterator[bytes]:
    """The name as the bytes that a machine has for it. It puts a mark for each letter that its encoding lacks, two for one that
    is two in UTF-16. None of the encodings has another letter as a character of ASCII, so that what is ASCII is the same in both."""
    in_units = _TWO_UNITS.sub("\uffff\uffff", name)
    for encoding in OF_MACHINES:
        for mark in ("replace", _UNDERSCORE):
            yield (name if encoding in ("gb18030", "utf-8") else in_units).encode(encoding, mark)


def encoding_of(raws: set[bytes]) -> str | None:
    """The encoding of names of which a zip does not say it: UTF-8 or GBK, None for any other. All of them are in one, as they
    were packed on one machine, and what is known of one is known of the others."""
    if not raws:
        return None
    try:
        names = [raw.decode("utf-8") for raw in raws]
    except UnicodeDecodeError:
        return "gbk" if _is_gbk(raws) else None
    if any(map(_CONTROL.search, names)):
        return None
    # Letters of two bytes each in UTF-8, as in French, Russian or Greek, can be a Chinese character each in GBK. Few Chinese
    # names are both, and only a zip that has no others is left as it was.
    return "utf-8" if any(letter > "\u07ff" for name in names for letter in name) or not _are_gb2312(raws) else None


def _are_gb2312(raws: set[bytes]) -> bool:
    try:
        for raw in raws:
            raw.decode("gb2312")
    except UnicodeDecodeError:
        return False
    return True


def _is_gbk(raws: set[bytes]) -> bool:
    """Whether names are in GBK beyond reasonable doubt. Korean and Japanese have their characters in the same bytes: Korean
    syllables end where the letters s to z of the common Chinese characters begin, and in the other encodings the second byte
    is often one that it never is here. A folder above ten thousand files is one name, and no more certain for them."""
    if not _are_gb2312(raws):
        return False
    characters = [character for part in {part for raw in raws for part in raw.split(b"/") if not part.isascii()}
                  for character in part.decode("gb2312") if not character.isascii()]
    written = [character.encode("gb2312") for character in characters]
    if any(0xA3 < code[0] < 0xB0 for code in written):      # kana, Greek and Cyrillic letters, frames
        return False
    written = [code for code in written if code[0] >= 0xB0]
    common = [code for code in written if code[0] <= 0xD7]
    return len(set(written)) > 1 and 5 * len(common) >= 4 * len(written) and any(code[0] >= 0xC9 for code in common)


@lru_cache(maxsize=1 << 16)
def misread(name: str) -> frozenset[str]:
    """What a scan may have had for the name that did not know its encoding, and took it for code page 437, which loses nothing."""
    found = set()
    for encoding in OF_MACHINES if not name.isascii() else ():
        with suppress(UnicodeEncodeError):
            found.add(name.encode(encoding).decode("cp437"))
    return frozenset(found - {name})


@lru_cache(maxsize=1 << 16)
def with_marks(name: str) -> frozenset[str]:
    """The same of a name with letters that the encoding of the machine lacks: of these it has only how many they are."""
    if name.isascii():
        return frozenset()
    found = {raw.decode("cp437") for raw in _written(name)}
    for one in readings(name):
        found |= {_LETTER.sub(mark, _TWO_UNITS.sub("\uffff\uffff", one)) for mark in "?_"}
    return frozenset(found - misread(name) - {name})


@lru_cache(maxsize=1 << 16)
def readings(name: str) -> frozenset[str]:
    """What a name may be: itself or, had it been taken for code page 437, what its bytes are in another encoding."""
    found = {name}
    with suppress(UnicodeEncodeError):
        raw = b"" if name.isascii() else name.encode("cp437")
        for encoding in OF_MACHINES if raw else ():
            with suppress(UnicodeDecodeError):
                found.add(one := raw.decode(encoding))
                if encoding == "cp932":
                    found.add(one.translate(_ALSO))
    return frozenset(found)


@lru_cache(maxsize=1 << 16)
def ends_within_a_letter(name: str) -> bool:
    """Whether the name can be the beginning of one whose next byte is that of a backslash, and was taken for the end of a folder's."""
    if name.isascii():
        return False
    with suppress(UnicodeEncodeError):
        raw = name.encode("cp437")
        for encoding in _OF_TWO_BYTES:
            try:
                raw.decode(encoding)
            except UnicodeDecodeError:
                with suppress(UnicodeDecodeError):
                    (raw + b"\\").decode(encoding)
                    return True
    return False


@lru_cache(maxsize=1 << 16)
def may_be_cut(name: str) -> bool:
    """Whether the name is likely to end within a letter: it may do so, and is no whole one in an encoding that :func:`read` knows."""
    if not ends_within_a_letter(name):
        return False
    raw = name.encode("cp437")
    for encoding in ("utf-8", "gb2312"):
        with suppress(UnicodeDecodeError):
            raw.decode(encoding)
            return False
    return True


@lru_cache(maxsize=1 << 16)
def beginnings(name: str) -> frozenset[str]:
    """What may have been taken for the name of a folder, where a byte of the name is that of a backslash."""
    return frozenset(one[:at.start()] for one in misread(name) | with_marks(name) for at in _BACKSLASH.finditer(one))


def is_known(name: str) -> bool:
    """Whether the name is what it says: it has a letter that no byte is in code page 437."""
    return not name.isascii() and not _OF_CODE_PAGE_437.issuperset(_LETTER.findall(name))


@lru_cache(maxsize=1 << 16)
def looks_misread(name: str) -> bool:
    """Whether nobody gives such a name, so that it is what the bytes of another one are in code page 437: it has frames and signs
    in it, or letters of two scripts. "á" and "ß" are names as they are, though either can be what was read for the other."""
    letters = [character for character in name if not character.isascii()]
    if not letters or not _OF_CODE_PAGE_437.issuperset(letters):
        return False
    scripts = {unicodedata.name(character, "").partition(" ")[0] for character in name if character.isalpha()}
    return len(scripts) > 1 or not all(map(str.isalpha, letters))


def forms(name: str) -> frozenset[str]:
    """What it may be, and what a scan may have had for that."""
    return readings(name).union(*map(misread, readings(name)))
