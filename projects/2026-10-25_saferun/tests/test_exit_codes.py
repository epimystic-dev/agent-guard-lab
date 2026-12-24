"""A run of saferun that did not finish must not look like a pass.

Exit code 1 means "warnings only", so a crash exits with 2 and prints one
line on standard error.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import unittest
from unittest import mock

from tests import support  # noqa: F401

from saferun import cli


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Runs "python -m saferun" with a command that breaks.
CRASH = """
import runpy, sys
from unittest import mock
from saferun import cli

sys.argv = ["saferun", "verify", "--", "x"]
with mock.patch.object(cli, "_main", side_effect=RuntimeError("x\\ny \\u00e9")):
    runpy.run_module("saferun", run_name="__main__")
"""


def _python(*args):
    env = dict(os.environ, PYTHONPATH=PKG_DIR, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, env=env, timeout=60,
    )
    return r.returncode, r.stdout, r.stderr


class CrashTests(unittest.TestCase):
    LINE = "saferun: internal error: RuntimeError: x\\ny \\xe9\n"

    def test_a_crash_exits_with_2_and_prints_one_line(self):
        self.assertEqual(_python("-c", CRASH), (2, "", self.LINE))

    def test_the_line_goes_to_the_given_stream(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(
            cli, "_main", side_effect=RuntimeError("x\ny \u00e9"),
        ):
            rc = cli.main(["--version"], stdout=out, stderr=err)
        self.assertEqual(
            (rc, out.getvalue(), err.getvalue()), (2, "", self.LINE))

    def test_an_interrupt_and_an_exit_are_not_crashes(self):
        for exc in (KeyboardInterrupt(), SystemExit(0)):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(cli, "_main", side_effect=exc):
                    with self.assertRaises(type(exc)):
                        cli.main([])

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys\nfrom saferun import cli\n"
                "def broken(*args, **kwargs):\n    raise RuntimeError('x')\n"
                "cli._main = broken\nsys.exit(cli.main([]))\n")
        with open(__file__, "rb") as read_only:
            r = subprocess.run([sys.executable, "-c", code], cwd=project, timeout=60,
                               stdout=subprocess.DEVNULL, stderr=read_only)
        self.assertEqual(r.returncode, 2)

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        err = io.StringIO()
        with mock.patch.object(cli, "_main", side_effect=Unprintable):
            self.assertEqual(cli.main([], stderr=err), 2)
        self.assertEqual(err.getvalue(), "saferun: internal error: Unprintable: (no message)\n")


if __name__ == "__main__":
    unittest.main()
