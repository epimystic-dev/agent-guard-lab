"""A run of actionlog that did not finish must not look like a pass.

Exit code 1 means "warnings only", so a crash exits with 2 and prints one
line on standard error. Hostile input gets the documented exit code on
every Python version.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from tests import support

from actionlog import cli
from actionlog.log import MAX_DEPTH


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Runs "python -m actionlog" with a command that breaks.
CRASH = """
import runpy, sys
from unittest import mock
from actionlog import cli

sys.argv = ["actionlog", "verify", "x"]
with mock.patch.object(cli, "_main", side_effect=RuntimeError("x\\ny \\u00e9")):
    runpy.run_module("actionlog", run_name="__main__")
"""


def _python(*args):
    env = dict(os.environ, PYTHONPATH=PKG_DIR, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, env=env, timeout=60,
    )
    return r.returncode, r.stdout, r.stderr


class CrashTests(unittest.TestCase):
    LINE = "actionlog: internal error: RuntimeError: x\\ny \\xe9\n"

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
        code = ("import sys\nfrom actionlog import cli\n"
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
        self.assertEqual(err.getvalue(), "actionlog: internal error: Unprintable: (no message)\n")


class HostileInputTests(unittest.TestCase):
    def test_a_file_that_cannot_be_read_as_json(self):
        path = support.new_log_path()
        for name, data in (
            ("arrays", b"[" * 20000 + b"]" * 20000 + b"\n"),
            ("objects", b'{"a":' * 20000 + b"1" + b"}" * 20000 + b"\n"),
            ("byte 0xE9", b'{"a": "caf\xe9"}\n'),
        ):
            support.write_bytes(path, data)
            # verify: a HIGH finding. show: at least one damaged line.
            for command, want in (("verify", 2), ("show", 1)):
                with self.subTest(name=name, command=command):
                    rc, out, err = _python("-m", "actionlog", command, path)
                    self.assertEqual(rc, want, err)
                    self.assertNotIn("Traceback", out + err)


class DeepPayloadTests(unittest.TestCase):
    """The limit is that of the library, not that of this Python."""

    def _append(self, payload):
        path = support.new_log_path()
        rc, _out, err = support.run_main(
            "append", path, "--action", "a", "--payload", payload)
        return rc, err, os.path.exists(path)

    def test_a_deeper_payload_is_refused_before_it_is_parsed(self):
        # What json.loads does with such a text depends on the version;
        # the patch stands for one that gives up. The second payload is
        # not an object, but the depth is judged first.
        with mock.patch.object(
            cli.json, "loads", side_effect=RecursionError("too deep"),
        ):
            for payload in (
                '{"a":' + "[" * MAX_DEPTH + "]" * MAX_DEPTH + "}",
                "[" * 12000 + "]" * 12000,
            ):
                with self.subTest(length=len(payload)):
                    self.assertEqual(self._append(payload), (
                        2,
                        "actionlog: cannot append: payload is nested more "
                        "than 500 levels deep\n",
                        False,
                    ))

    def test_a_payload_at_the_limit_is_written(self):
        n = MAX_DEPTH - 1
        for payload in (
            '{"a":' + "[" * n + "]" * n + "}",
            json.dumps({"a": "[" * 2000}),
        ):
            with self.subTest(length=len(payload)):
                self.assertEqual(self._append(payload), (0, "", True))


if __name__ == "__main__":
    unittest.main()
