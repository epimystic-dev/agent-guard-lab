"""verify and tail must give a documented answer for any file."""

from __future__ import annotations

import io
import json
import random
import unittest

from tests import support

from budgetgov import Governor
from budgetgov.cli import main


def _healthy_bytes():
    path = support.temp_record_path()
    with Governor(record_path=path).session(label="x") as s:
        s.before_call(1, 0.5)
        s.after_call(1, 0.5)
    with open(path, "rb") as f:
        return f.read()


class DamagedInputs(unittest.TestCase):
    def setUp(self):
        self.path = support.temp_record_path()

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        rc = main(list(argv), stdout=out, stderr=err)
        self.assertNotIn("Traceback", err.getvalue())
        return rc, out.getvalue()

    def _check(self, data, expected=None):
        path = self.path
        with open(path, "wb") as f:
            f.write(data)
        rc, out = self._run("verify", "--json", path)
        verdict = json.loads(out)["verdict"]
        self.assertEqual(
            rc, {"healthy": 0, "needs-attention": 1, "unhealthy": 2}[verdict],
        )
        if expected is not None:
            self.assertEqual(rc, expected)
            self.assertEqual(self._run("verify", path)[0], rc)
        # tail prints what can be read, and returns 2 for the rest.
        tail_rc, out = self._run("tail", path)
        self.assertIn(tail_rc, (0, 2))
        if rc != 2:
            self.assertEqual(tail_rc, 0)

    def test_collection(self):
        good = _healthy_bytes()
        text = good.decode("utf-8")
        for name, data, expected in (
            ("untouched", good, 0),
            ("empty", b"", 1),
            ("invalid utf-8", good + b"\xff\xfe\n", 2),
            ("nul", good + b"\x00\n", 2),
            ("utf-16", text.encode("utf-16"), 2),
            ("byte order mark", b"\xef\xbb\xbf" + good, 2),
            ("5", good + b"5\n", 2),
            ("null", good + b"null\n", 2),
            ("[]", good + b"[]\n", 2),
            ("string", good + b'"x"\n', 2),
            ("nested", good + b"[" * 100000 + b"]" * 100000 + b"\n", 2),
            ("long number", good + b"1" * 5000 + b"\n", 2),
            ("half last line", good[:-20], 2),
            ("10 MB line", good + b"x" * 10 ** 7 + b"\n", 2),
        ):
            with self.subTest(name=name):
                self._check(data, expected)

    def test_nested_payload(self):
        # The depth that the parser and the encoder accept differs
        # between Python versions, and between the two.
        for depth in (500, 1000, 10000, 100000):
            with self.subTest(depth=depth):
                self._run_nested('"opened"', depth)

    def test_nested_kind(self):
        # Python 3.15 parses 20000 levels, but str() refuses them.
        for depth in (20000, 100000):
            with self.subTest(depth=depth):
                self._run_nested("[" * depth + "]" * depth, 1)

    def _run_nested(self, kind, depth):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "ts": 1.0, "kind": ' + kind + ', "payload": '
                    '{"x": ' + "[" * depth + "]" * depth + "}}\n")
        self.assertIn(self._run("verify", self.path)[0], (1, 2))
        self.assertIn(self._run("tail", self.path)[0], (0, 2))

    def test_flipped_bytes(self):
        good = _healthy_bytes()
        for seed in range(20):
            rng = random.Random(seed)
            data = bytearray(good)
            for _ in range(rng.randint(1, 3)):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            with self.subTest(seed=seed):
                self._check(bytes(data))


if __name__ == "__main__":
    unittest.main()
