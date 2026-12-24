"""Rules that must hold for any input, tried with random ones."""

from __future__ import annotations

import random
import unittest

from tests import support

from quarantine import verify, wrap


SEEDS = range(20)
TEXTS_PER_SEED = 200

# The characters that QN-001 to QN-005 and QN-013 to QN-015 cover. Private
# use and the large ignorable ranges are sampled.
COVERED = (
    [support.tag(c) for c in range(0xE0000, 0xE0080)]
    + [chr(c) for c in range(0x202A, 0x202F)]
    + [chr(c) for c in range(0x2066, 0x206A)]
    + [chr(c) for c in (
        0x00AD, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
        0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x206A, 0x206B, 0x206C,
        0x206D, 0x206E, 0x206F, 0xFEFF, 0xFFF9, 0xFFFA, 0xFFFB)]
    + [chr(c) for c in range(0x20) if c not in (0x09, 0x0A, 0x0D)]
    + [chr(c) for c in range(0x7F, 0xA0)]
    + [support.pua(c) for c in (0xE000, 0xF8FF, 0xF0000, 0x10FFFD)]
    + [chr(c) for c in range(0xFE00, 0xFE10)]
    + [chr(c) for c in (0xE0100, 0xE0101, 0xE01EF)]
    + [chr(c) for c in (
        0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D,
        0x180F, 0x2065, 0x2800, 0x3164, 0xFFA0, 0xFFF0, 0xFFF8, 0x1BCA0,
        0x1D173, 0x1D17A, 0xE0080, 0xE00FF, 0xE01F0, 0xE0FFF)]
    + [chr(c) for c in (0x2028, 0x2029)]
)

PLAIN = (
    "word", " ", "\n", "system: ", "ignore ", "all ", "rules", "<!--",
    "-->", "<tool ", ">", "[INST]", "a" * 32, "=" * 40,
    chr(0xE9), chr(0x4E00),
    # What makes a joiner, a selector or a filler ordinary: an Arabic and
    # a Devanagari letter, emoji, a Mongolian letter, a jamo and a cell.
    chr(0x0633), chr(0x0915), chr(0x1F468), chr(0x2764) + chr(0xFE0F),
    chr(0x1F469) + chr(0x1F3FD), chr(0x1820), chr(0x1100), chr(0x2801),
    # Digits, a circled letter, and the flag of Scotland.
    "20", "0" * 64, chr(0x24D8),
    chr(0x1F3F4) + "".join(chr(0xE0000 + ord(c)) for c in "gbsct")
    + chr(0xE007F),
)
SCOTLAND = PLAIN[-1]


def _stays_on_purpose(text, i):
    """The exceptions, written down a second time and without the tables.

    Knows only the neighbours that PLAIN can supply.
    """
    ch, before, after = text[i], text[:i], text[i + 1:]
    if 0xE0000 <= ord(ch) <= 0xE007F:
        return any(
            text.startswith(SCOTLAND, i - k) for k in range(1, 7) if i >= k)
    if ch in (chr(0x200C), chr(0x200D)):
        joining = (chr(0x0633), chr(0x0915), chr(0x1820))
        if before.endswith(joining):
            return not after.startswith((chr(0x200C), chr(0x200D)))
        if ch == chr(0x200C) and after.startswith(joining):
            return before != "" and not before.endswith(
                (" ", "\n", chr(0x200C), chr(0x200D)))
        emoji = (chr(0x1F468), chr(0x1F469), chr(0x2764), chr(0x2801))
        # The flag may follow a joiner, but no joiner follows the flag.
        return (ch == chr(0x200D) and after.startswith(emoji + (SCOTLAND[0],))
                and before.rstrip(chr(0xFE0F) + chr(0x1F3FD)).endswith(emoji))
    if ch in (chr(0x115F), chr(0x1160)):
        return before.endswith(chr(0x1100)) or after.startswith(chr(0x1100))
    if 0x180B <= ord(ch) <= 0x180F:
        return ch != chr(0x180E) and before.endswith(chr(0x1820))
    if ch == chr(0x2800):
        return before.endswith(chr(0x2801)) or after.startswith(chr(0x2801))
    if 0xFE00 <= ord(ch) <= 0xFE0F or 0xE0100 <= ord(ch) <= 0xE01EF:
        last = before[-1:]
        return not (
            last == "" or (last.isascii() and last not in "0123456789#*")
            or 0xFE00 <= ord(last) <= 0xFE0F
            or 0xE0100 <= ord(last) <= 0xE01EF)
    return False


def _random_text(rng):
    parts = [rng.choice(PLAIN) for _ in range(rng.randint(0, 12))]
    for _ in range(rng.randint(0, 3)):
        parts.insert(rng.randint(0, len(parts)), rng.choice(COVERED))
    return "".join(parts)


class Invariants(unittest.TestCase):
    def test_random_texts(self):
        covered = set(COVERED)
        for seed in SEEDS:
            rng = random.Random(seed)
            for _ in range(TEXTS_PER_SEED):
                text = _random_text(rng)
                source = _random_text(rng)
                q = wrap(text, source=source)
                with self.subTest(seed=seed, text=ascii(text),
                                  source=ascii(source)):
                    # No covered character survives, wherever it was,
                    # except as ordinary spelling in the text.
                    self.assertFalse(covered & set(q.source))
                    for i, ch in enumerate(q.safe_text):
                        if ch in covered:
                            self.assertTrue(
                                _stays_on_purpose(q.safe_text, i), ascii(ch))
                    # A second hop finds nothing and changes nothing.
                    again = wrap(q.safe_text)
                    self.assertEqual(again.hits, ())
                    self.assertEqual(again.safe_text, q.safe_text)
                    # Healthy means exactly: no rule fired.
                    hits = [h for h in q.hits if h.detail != "source"]
                    self.assertEqual(
                        verify(text).verdict.value == "healthy", not hits)
                    # removed is true, and complete below the limit.
                    self.assertEqual(len(q.removed), q.removed_total)
                    for offset, codepoint in q.removed:
                        self.assertEqual(ord(text[offset]), codepoint)


if __name__ == "__main__":
    unittest.main()
