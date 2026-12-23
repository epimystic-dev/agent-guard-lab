"""The example must show what it promises: calls that run, then a stop."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest

from tests import support  # noqa: F401

from budgetgov import Verdict, load_record, verify_record

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _snapshot():
    found = {}
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".pytest_tmp", "__pycache__")]
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as f:
                found[path] = f.read()
    return found


class ExampleRuns(unittest.TestCase):
    def test_calls_then_stops_and_leaves_the_project_alone(self):
        empty = tempfile.mkdtemp(prefix="cwd_")
        temp = tempfile.mkdtemp(prefix="tmp_")
        env = dict(
            os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1",
            TMPDIR=temp, TEMP=temp, TMP=temp,
        )
        before = _snapshot()
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "examples", "wrap_a_loop.py")],
            cwd=empty, env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(_snapshot(), before)
        self.assertEqual(os.listdir(empty), [])
        self.assertIn("stopped at call 6 by spend cap", r.stdout)

        path = re.search(r"^record: (.*)$", r.stdout, re.M).group(1).strip()
        self.assertTrue(
            os.path.realpath(path).startswith(os.path.realpath(temp)), path,
        )
        kinds = [e.kind for e in load_record(path)]
        self.assertEqual(
            kinds, ["opened"] + ["reservation"] * 6 + ["refused", "closed"],
        )
        self.assertEqual(verify_record(path).verdict, Verdict.HEALTHY)


if __name__ == "__main__":
    unittest.main()
