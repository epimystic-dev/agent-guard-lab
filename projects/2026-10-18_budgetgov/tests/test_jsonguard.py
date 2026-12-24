"""The nesting limit counts brackets outside strings, at little cost."""

from __future__ import annotations

import json
import tracemalloc
import unittest

from budgetgov import _jsonguard


def position(text, limit):
    """Where the text is nested deeper than ``limit``, or None."""
    try:
        _jsonguard.check_depth(text, limit)
    except json.JSONDecodeError as exc:
        return exc.pos
    return None


class JsonGuardTest(unittest.TestCase):
    def test_brackets_in_strings_do_not_count(self):
        for text in ("[", "\\", '"', '\\"[', '"[[', "\\\\[", "]]", "a\\\\\\\"[{"):
            with self.subTest(text=text):
                document = json.dumps([text, {text: [1]}])
                self.assertEqual(json.loads(document)[0], text)
                self.assertIsNone(position(document, 3))
                self.assertEqual(position(document, 2), document.rindex("["))

    def test_bytes_in_every_encoding_that_json_reads(self):
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-32"):
            with self.subTest(encoding=encoding):
                self.assertEqual(_jsonguard.loads('["\u00e9"]'.encode(encoding)), ["\u00e9"])

    def test_a_long_string_with_escapes_needs_little_memory(self):
        text = json.dumps(['say "yes"\n' * 50000])
        tracemalloc.start()
        try:
            self.assertIsNone(position(text, 1))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 8 * len(text))


if __name__ == "__main__":
    unittest.main()
