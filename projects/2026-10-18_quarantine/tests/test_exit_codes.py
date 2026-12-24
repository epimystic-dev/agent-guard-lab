"""Exit code 1 means "warnings only", so a crash must not end with it."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import support  # noqa: F401

from quarantine import cli


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, *args], capture_output=True, encoding="utf-8",
        env=env, timeout=60,
    )


class Crash(unittest.TestCase):
    MESSAGE = "quarantine: internal error: RuntimeError: x\\ny\n"

    def test_as_a_process(self):
        r = _run("-c", (
            "import sys\n"
            "from quarantine import cli\n"
            "def broken(*args, **kwargs):\n"
            "    raise RuntimeError('x\\ny')\n"
            "cli._main = broken\n"
            "sys.exit(cli.main(['scan', 'in.txt']))\n"
        ))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        self.assertEqual(r.stderr, self.MESSAGE)

    def test_message_goes_to_the_given_stream(self):
        err = io.StringIO()
        with mock.patch.object(
                cli, "_main", side_effect=RuntimeError("x\ny")):
            self.assertEqual(cli.main(["scan", "in.txt"], stderr=err), 2)
        self.assertEqual(err.getvalue(), self.MESSAGE)

    def test_interrupt_is_not_caught(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main([])

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys\nfrom quarantine import cli\n"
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
        self.assertEqual(err.getvalue(), "quarantine: internal error: Unprintable: (no message)\n")


class HostileFiles(unittest.TestCase):
    def test_no_traceback(self):
        path = os.path.join(tempfile.mkdtemp(prefix="qexit_"), "in.txt")
        for name, data, expected in (
            # Scanned as text; the long runs of brackets are a warning.
            ("nested brackets", b"[" * 20000 + b"]" * 20000, 1),
            # A byte that is not UTF-8 is read as U+FFFD.
            ("byte 0xE9", b"caf\xe9\n", 0),
        ):
            with open(path, "wb") as f:
                f.write(data)
            for command, code in (("scan", expected), ("wrap", 0)):
                with self.subTest(name=name, command=command):
                    r = _run("-m", "quarantine", command, path)
                    self.assertEqual(r.returncode, code, r.stderr)
                    self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_unknown_option(self):
        self.assertEqual(_run("-m", "quarantine", "--nope").returncode, 2)


if __name__ == "__main__":
    unittest.main()
