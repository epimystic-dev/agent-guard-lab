"""Character tables, and the shadow in which look-alikes are plain letters.

The tables are written out, so that results do not depend on the Unicode
version of the Python in use, apart from accents that are newer than it.
They need a check with every new version of the standard. Sources:
DerivedCoreProperties.txt for the ignorable characters, and the
confusables list of UTS #39, restricted to single letters, for the
look-alikes. Styled letters are taken by their Unicode names.

Each class is the inside of a regular-expression character class.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple


VARIATION_SELECTORS = r"\uFE00-\uFE0F\U000E0100-\U000E01EF"

# Characters that programs display as nothing and that no other class
# covers, and the empty Braille cell. The unassigned ones are hidden too.
IGNORABLE = (
    r"\u034F\u115F\u1160\u17B4\u17B5\u180B-\u180D\u180F\u2065\u2800\u3164"
    r"\uFFA0\uFFF0-\uFFF8\U0001BCA0-\U0001BCA3\U0001D173-\U0001D17A"
    r"\U000E0080-\U000E00FF\U000E01F0-\U000E0FFF"
)

# Line breaks other than LF and CR LF.
LINE_BREAKS = r"\u2028\u2029"

# The classes of neighbours below contain no character that is removed
# itself. Otherwise it would excuse a joiner or filler next to it, which
# would then stay alone and hide a keyword.

# Scripts that spell words with joiners. Left out: the direction mark
# U+061C, and U+17B4 and U+17B5, which are displayed as nothing.
_JOINING = re.compile(
    r"[\u0600-\u061B\u061D-\u077F\u07C0-\u07FF\u08A0-\u0DFF"
    r"\u0F00-\u109F\u1780-\u17B3\u17B6-\u17FF\u1820-\u18AF"
    r"\uA840-\uA87F\uFB50-\uFDFF\uFE70-\uFEFE]"
)
# Left out: U+2800, which may be removed, and the letters and digits in
# circles and squares (U+2460 to U+24FF, U+2776 to U+2793, U+1F100 to
# U+1F1FF). No emoji joins those, and a joiner between them would hide a
# word.
_EMOJI = re.compile(
    r"[\U0001F000-\U0001F0FF\U0001F200-\U0001FAFF\u2190-\u245F"
    r"\u2500-\u2775\u2794-\u27FF\u2801-\u2BFF\u3030\u303D]"
)
SKIN_TONES = "\U0001F3FB\U0001F3FC\U0001F3FD\U0001F3FE\U0001F3FF"
EMOJI_STYLE = "\uFE0F"
# Hangul jamo without the two fillers U+115F and U+1160.
_JAMO = re.compile(r"[\u1100-\u115E\u1161-\u11FF\uA960-\uA97F\uD7B0-\uD7FF]")
_MONGOLIAN = re.compile(r"[\u1820-\u18AA]")
_BRAILLE = re.compile(r"[\u2801-\u28FF]")
_SELECTOR = re.compile("[" + VARIATION_SELECTORS + "]")

_JOINERS = ("\u200C", "\u200D")

# The flags of England, Scotland and Wales are a black flag, the name of
# the region in TAG characters and a cancel tag. They are the only such
# sequences that Unicode recommends, so they carry no free message.
BLACK_FLAG = "\U0001F3F4"
REGION_TAGS = "(?<=" + BLACK_FLAG + ")(?:" + "|".join(
    "".join(chr(0xE0000 + ord(c)) for c in region)
    for region in ("gbeng", "gbsct", "gbwls")
) + ")\U000E007F"

# Letters that are Latin ones or can look like them: Latin, Greek,
# Cyrillic, Armenian, and their raised, lowered and styled forms. Left
# out are the letters that look like punctuation, because a reader sees a
# new word after them: clicks (U+01C0 is a vertical bar, U+01C3 an
# exclamation mark), glottal stops (question marks), modifier letters
# (apostrophes, primes, colons, accents), and a few single ones.
LATIN_LIKE = (
    r"A-Za-z\u00AA-\u01BF\u01C4-\u0240\u0243-\u0293\u0299-\u02B8"
    r"\u02E0-\u02E4\u0370-\u0373\u0376-\u0558\u0560-\u058F"
    r"\u1C80-\u1C8F\u1D00-\u1DBF\u1E00-\u1FFF"
    r"\u2071-\u209C\u2100-\u218F\u2C60-\u2C7F\uA640-\uA67E\uA680-\uA69F"
    r"\uA722-\uA787\uA78D\uA78E\uA790-\uA7F6\uA7F8-\uA7FF"
    r"\uAB30-\uAB6F\uFB00-\uFB17\uFF21-\uFF5A"
    r"\U00010780\U00010783-\U000107B2\U000107BA-\U000107BF"
    r"\U0001D400-\U0001DF09\U0001DF0B-\U0001DFFF\U0001E030-\U0001E08F"
)


def is_emoji(ch: str) -> bool:
    return _EMOJI.match(ch) is not None


def is_ordinary(chars: str, prev: str, after_emoji: bool, following: str) -> bool:
    """Whether invisible characters are ordinary spelling where they are.

    ``chars`` is one character, or a run of variation selectors. ``prev``
    is the last character that was kept, ``following`` the next one in
    the text; both are empty at the ends. ``after_emoji`` looks past an
    emoji style and skin tones.
    """
    if chars in _JOINERS:
        if _JOINING.match(prev) and following not in _JOINERS:
            return True
        if chars == "\u200C" and _JOINING.match(following):
            # A suffix after a foreign word, a number or a bracket, as in
            # the Persian plural of an abbreviation.
            return prev != "" and not prev.isspace() and prev not in _JOINERS
        return chars == "\u200D" and after_emoji and is_emoji(following)
    if chars in ("\u115F", "\u1160"):
        return bool(_JAMO.match(prev) or _JAMO.match(following))
    if chars in ("\u180B", "\u180C", "\u180D", "\u180F"):
        return bool(_MONGOLIAN.match(prev))
    if chars == "\u2800":
        return bool(_BRAILLE.match(prev) or _BRAILLE.match(following))
    if _SELECTOR.match(chars):
        # One selects an emoji style, a keycap or a CJK variant. In
        # ASCII, only the characters of keycaps have variants.
        if len(chars) > 1 or prev == "":
            return False
        if prev.isascii():
            return prev in "0123456789#*"
        return not prev.isspace() and not _SELECTOR.match(prev)
    return False


# Each plain letter, followed by the codepoints that look like it.
_SMALL = """
a 0251 03B1 0430   c 03F2 0441   d 0501   e 212E 0435 04BD   g 0261 0581
h 04BB 0570   i 0131 0269 03B9 0456 0582   j 03F3 0458 0575   l 04CF
n 0578 057C   o 03BF 03C3 043E 0585   p 03C1 03F1 0440
q 051B 0563 0566   r 0433   s 0455   u 028B 03C5 057D   v 03BD 0475
w 0448 0461 051D 0561   x 0445   y 03B3 0443 04AF
"""
_CAPITAL = """
A 0391 0410   B 0392 0412 042C   C 03F9 0421   E 0395 0415   G 050C
H 0397 041D   I 0399 0406 04C0   J 037F 0408   K 039A 041A   M 039C 041C
N 039D   O 039F 041E 0555   P 03A1 0420   S 0405 054F   T 03A4 0422
U 054D   V 0474   W 051C   X 03A7 0425   Y 03A5 0423 04AE
"""
# The list maps these to small capitals; attackers use them as letters.
_SMALL_CAPITAL = "b 0432   h 043D   k 043A 03BA   m 043C   t 0442 03C4"
# Small capitals and white letters on black, which have no decomposition.
_STYLED = """
A 1D00   B 0299   C 1D04   D 1D05   E 1D07   F A730   G 0262   H 029C
I 026A   J 1D0A   K 1D0B   L 029F   M 1D0D   N 0274   O 1D0F   P 1D18
Q A7AF   R 0280   S A731   T 1D1B   U 1D1C   V 1D20   W 1D21   Y 028F
Z 1D22
""" + " ".join(
    "%c %X %X" % (65 + i, 0x1F150 + i, 0x1F170 + i) for i in range(26))
# Raised, lowered and outlined letters that Unicode 14 to 17 added. The
# oldest supported Python knows version 13. NFKD decomposes older ones.
_NEWER = """
C A7F2   F A7F3   Q A7F4   S A7F1   q 107A5
B 10784   G 10792   H 10796   R 107AA   Y 107B2
a 1E030 1E051   b 1E032 1E053   c 1E03F 1E05E   e 1E035 1E056
i 1E04C 1E068   j 1E04D   k 1E039 1E05A   l 1E050   m 1E03B
o 1E03C 1E05C   p 1E03E   r 1E033 1E054   s 1E069   t 1E040
w 1E046 1E064   x 1E043 1E061   y 1E041 1E04F 1E05F
""" + " ".join("%c %X" % (65 + i, 0x1CCD6 + i) for i in range(26))


def _read_lookalikes(*tables: str) -> Dict[str, str]:
    result = {}
    letter = ""
    for word in " ".join(tables).split():
        if len(word) == 1:
            letter = word
        else:
            result[chr(int(word, 16))] = letter
    return result


_LOOKALIKES = _read_lookalikes(
    _SMALL, _CAPITAL, _SMALL_CAPITAL, _STYLED, _NEWER)


# The characters that can look like a plain letter or be a mark. The
# rest are ASCII, ideographs, Hangul syllables, private use, and planes
# without either; leaving them out bounds the cache of _fold_char.
_FOLDABLE = re.compile(
    r"[^\x00-\x7F\u3400-\u9FFF\uAC00-\uD7AF\uE000-\uFAFF"
    r"\U0001FC00-\U000E00FF\U000E01F0-\U0010FFFF]+"
)


@lru_cache(maxsize=None)
def _fold_char(ch: str) -> str:
    """The plain letters that a character looks like, nothing for a mark
    on another letter or a joiner, and the character itself in all other
    cases.
    """
    if ch in _JOINERS:
        # One that stayed as ordinary spelling must not split a keyword.
        return ""
    if ch in _LOOKALIKES:
        return _LOOKALIKES[ch]
    parts = []
    for part in unicodedata.normalize("NFKD", ch):
        if unicodedata.category(part).startswith("M"):
            continue
        if part.isascii():
            parts.append(part)
        elif part in _LOOKALIKES:
            parts.append(_LOOKALIKES[part])
        else:
            parts.extend(_LOOKALIKES.get(c, c) for c in part.casefold())
    folded = "".join(parts)
    # Other letters can be part of no keyword. Kept as they are, they do
    # not make the shadow longer: one Arabic ligature is 18 letters.
    if folded.isascii() or any("!" <= c <= "~" for c in folded):
        return folded
    return ch


def fold(text: str) -> Tuple[str, Optional[Sequence[int]]]:
    """Return the shadow of text and the way back.

    ``index[i]`` is the position in text of the character that became
    position i of the shadow. It is None for ASCII, whose shadow is the
    text itself.
    """
    if text.isascii():
        return text, None
    out = []
    index: List[int] = []
    end = 0
    for m in _FOLDABLE.finditer(text):
        start = m.start()
        out.append(text[end:start])
        index.extend(range(end, start))
        end = m.end()
        for i, ch in enumerate(m.group(), start):
            folded = _fold_char(ch)
            out.append(folded)
            if len(folded) == 1:
                index.append(i)
            else:
                index.extend([i] * len(folded))
    out.append(text[end:])
    index.extend(range(end, len(text)))
    return "".join(out), index


def is_mark(ch: str) -> bool:
    """Whether the character has no place in the shadow."""
    return _FOLDABLE.match(ch) is not None and not _fold_char(ch)
