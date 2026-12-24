"""scan and wrap must give a documented answer for any file."""

from __future__ import annotations

import io
import json
import os
import random
import tempfile
import unittest

from tests import support  # noqa: F401

from quarantine.cli import main


GOOD = ("An ordinary paragraph.\n<!-- note -->\nsystem: x\n"
        + "caf" + chr(0xE9) + "\n").encode("utf-8")


class DamagedInputs(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(prefix="qdam_"), "in.txt")

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        rc = main(list(argv), stdout=out, stderr=err)
        self.assertNotIn("Traceback", err.getvalue())
        return rc, out.getvalue()

    def _check(self, data, expected=None):
        with open(self.path, "wb") as f:
            f.write(data)
        rc, out = self._run("scan", "--json", self.path)
        verdict = json.loads(out)["verdict"]
        self.assertEqual(
            rc, {"healthy": 0, "needs-attention": 1, "unhealthy": 2}[verdict],
        )
        if expected is not None:
            self.assertEqual(rc, expected)
        self.assertEqual(self._run("scan", self.path)[0], rc)
        self.assertEqual(self._run("wrap", self.path)[0], 0)

    def test_collection(self):
        for name, data, expected in (
            ("untouched", GOOD, 1),
            ("empty", b"", 0),
            ("invalid utf-8", b"ordinary \xff\xfe\n", 0),
            ("nul", b"ordinary \x00\n", 1),
            ("utf-16", "ordinary".encode("utf-16"), 1),
            ("byte order mark", b"\xef\xbb\xbfordinary\n", 0),
            ("5", b"5\n", 0),
            ("null", b"null\n", 0),
            ("[]", b"[]\n", 0),
            ("string", b'"x"\n', 0),
            ("nested", b"[" * 100000 + b"]" * 100000 + b"\n", 1),
            ("long number", b"1" * 5000 + b"\n", 1),
            ("half last line", b"ordinary\nordi", 0),
            ("10 MB line", b"x" * 10 ** 7 + b"\n", 2),
        ):
            with self.subTest(name=name):
                self._check(data, expected)

    def test_flipped_bytes(self):
        for seed in range(20):
            rng = random.Random(seed)
            data = bytearray(GOOD)
            for _ in range(rng.randint(1, 3)):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            with self.subTest(seed=seed):
                self._check(bytes(data))


if __name__ == "__main__":
    unittest.main()
