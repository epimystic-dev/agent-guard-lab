"""A run of budgetgov that did not finish must not look like a pass.

Exit code 1 means "warnings only", so a crash exits with 2 and prints one
line on standard error. JSON nested deeper than 256 levels is unreadable
input on every Python version.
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

from budgetgov import cli, _jsonguard


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Runs "python -m budgetgov" with a command that breaks.
CRASH = """
import runpy, sys
from unittest import mock
from budgetgov import cli

sys.argv = ["budgetgov", "verify", "x"]
with mock.patch.object(cli, "_main", side_effect=RuntimeError("x\\ny \\u00e9")):
    runpy.run_module("budgetgov", run_name="__main__")
"""


def _python(*args):
    env = dict(os.environ, PYTHONPATH=PKG_DIR, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, env=env, timeout=60,
    )
    return r.returncode, r.stdout, r.stderr


class CrashTests(unittest.TestCase):
    LINE = "budgetgov: internal error: RuntimeError: x\\ny \\xe9\n"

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
        code = ("import sys\nfrom budgetgov import cli\n"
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
        self.assertEqual(err.getvalue(), "budgetgov: internal error: Unprintable: (no message)\n")


def _record(value):
    return (
        '{"seq": 1, "ts": 1.0, "kind": "opened", "payload": ' + value + "}\n"
        '{"seq": 2, "ts": 2.0, "kind": "closed", "payload": {}}\n'
    )


def _arrays(levels):
    return "[" * levels + "]" * levels


def _objects(levels):
    return '{"a":' * levels + "1" + "}" * levels


class HostileInputTests(unittest.TestCase):
    def setUp(self):
        self.path = support.temp_record_path()

    def _write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_a_file_that_cannot_be_read_as_json(self):
        for name, data in (
            ("arrays", _arrays(20000).encode() + b"\n"),
            ("objects", _objects(20000).encode() + b"\n"),
            ("in a payload", _record(_objects(20000)).encode()),
            ("byte 0xE9", b'{"a": "caf\xe9"}\n'),
        ):
            self._write(data)
            for command in ("verify", "tail"):
                with self.subTest(name=name, command=command):
                    rc, out, err = _python("-m", "budgetgov", command, self.path)
                    self.assertEqual(rc, 2, err)
                    self.assertNotIn("Traceback", out + err)

    def test_the_limit_is_256_levels_for_verify_and_tail(self):
        # The line itself is one level, and so is the payload object.
        for name, inner, want in (
            ("arrays, 256", _arrays(254), 0),
            ("arrays, 257", _arrays(255), 2),
            ("objects, 256", _objects(254), 0),
            ("objects, 257", _objects(255), 2),
            ("brackets in a string", '"' + "[{" * 2000 + '"', 0),
        ):
            self._write(_record('{"x": ' + inner + "}").encode())
            for command in ("verify", "tail"):
                with self.subTest(name=name, command=command):
                    out, err = io.StringIO(), io.StringIO()
                    rc = cli.main([command, self.path], stdout=out, stderr=err)
                    self.assertEqual(rc, want, err.getvalue())
                    if want:
                        self.assertIn(
                            "record line 1 is not JSON: nesting deeper than "
                            "256 levels", out.getvalue() + err.getvalue())


class JsonGuardTests(unittest.TestCase):
    def test_256_levels_are_read_and_257_are_refused(self):
        for build in (_arrays, _objects):
            with self.subTest(build=build.__name__):
                self.assertEqual(
                    _jsonguard.loads(build(256)), json.loads(build(256)))
                with self.assertRaises(json.JSONDecodeError):
                    _jsonguard.loads(build(257))

    def test_the_error_names_the_place(self):
        with self.assertRaises(json.JSONDecodeError) as caught:
            _jsonguard.loads("[\n" + _arrays(256) + "]")
        self.assertEqual((caught.exception.lineno, caught.exception.colno),
                         (2, 256))

    def test_only_open_brackets_outside_strings_count(self):
        for text in (
            json.dumps(["[" * 300, "{" * 300, '\\"' + "[" * 300]),
            json.dumps({"[" * 300: 1}),
            "[" + ",".join(["[]"] * 1000) + "]",
        ):
            with self.subTest(text=text[:20]):
                self.assertEqual(_jsonguard.loads(text), json.loads(text))

    def test_bytes_files_and_options(self):
        self.assertEqual(_jsonguard.loads(b'["\xc3\xa9"]'), ["\u00e9"])
        self.assertEqual(
            _jsonguard.load(io.StringIO("[NaN]"), parse_constant=str), ["NaN"])
        with self.assertRaises(UnicodeDecodeError):
            _jsonguard.loads(b'["\xe9"]')


if __name__ == "__main__":
    unittest.main()
