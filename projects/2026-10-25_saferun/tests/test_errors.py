"""Every failure is a SafeRunError and exit code 2, never a traceback."""

from __future__ import annotations

import errno
import functools
import io
import json
import os
import signal
import unittest
from unittest import mock

from tests import support

from saferun import RunSpawnFailed, SafeRunError, SafeRunner, runner
from saferun.cli import main


PY = support.python_argv0()


def _main(*args):
    out, err = io.StringIO(), io.StringIO()
    rc = main(list(args), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


class SpawnFailureTests(unittest.TestCase):
    def test_missing_program(self):
        wd = support.new_workdir()
        missing = os.path.join(support.new_workdir(), "nosuchtool")
        for cmd in ("nosuchtool", missing):
            with self.subTest(cmd=cmd):
                with self.assertRaises(RunSpawnFailed) as cx:
                    SafeRunner(["nosuchtool"], wd).run([cmd])
                self.assertIsInstance(cx.exception, SafeRunError)
                self.assertEqual(cx.exception.argv0, cmd)
                self.assertEqual(cx.exception.errno, errno.ENOENT)

    def test_null_byte_in_an_argument(self):
        with self.assertRaises(RunSpawnFailed) as cx:
            SafeRunner([PY], support.new_workdir()).run([PY, "a\x00b"])
        self.assertIsNone(cx.exception.errno)

    def test_bad_env(self):
        with self.assertRaises(RunSpawnFailed):
            SafeRunner(
                [PY], support.new_workdir(), env={"PATH": None},
            ).run([PY, "-c", "pass"])


class LostExitCodeTests(unittest.TestCase):
    """If SIGCHLD is ignored, subprocess reports 0 for every program."""

    def _check(self):
        rc, out, err = _main(
            "run", "--allowed", PY, "--workdir", support.new_workdir(),
            "--timeout", "60", "--", PY, "-c", "raise SystemExit(3)")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("saferun: spawn failed", err)
        self.assertIn("SIGCHLD is ignored", err)

    def test_the_program_is_not_started(self):
        # Windows has no SIGCHLD, so the answer is imitated.
        with mock.patch.object(signal, "SIGCHLD", 17, create=True), \
                mock.patch.object(signal, "getsignal",
                                  return_value=signal.SIG_IGN), \
                mock.patch.object(runner, "_ProcessTree",
                                  side_effect=OSError("started")) as tree:
            self._check()
        tree.assert_not_called()

    @unittest.skipUnless(hasattr(signal, "SIGCHLD"), "needs SIGCHLD")
    def test_with_the_real_signal(self):
        before = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            self._check()
        finally:
            signal.signal(signal.SIGCHLD, before)


class LostOutputTests(unittest.TestCase):
    """The program ends with 0, but saferun fails to read its output."""

    def _run_with(self, exc, call):
        class Broken(bytearray):
            def extend(self, chunk):
                raise exc

        with mock.patch.object(runner, "bytearray", Broken, create=True):
            return call()

    def test_the_run_is_a_failure(self):
        wd = support.new_workdir()
        for exc in (MemoryError("x"), OSError("x"), ValueError("x")):
            with self.subTest(exc=type(exc).__name__):
                with self.assertRaises(SafeRunError) as cx:
                    self._run_with(exc, lambda: SafeRunner(
                        [PY], wd, timeout_sec=60,
                    ).run([PY, "-c", "print(1)"]))
                self.assertIs(cx.exception.__cause__, exc)

    def test_the_command_line_exits_with_2(self):
        wd = support.new_workdir()
        message = ("the output of the subprocess could not be read: "
                   "MemoryError('x')")
        for code in ("print(1)", "print(1); raise SystemExit(3)"):
            for flags, expected_out, expected_err in (
                ([], "", "saferun: read failed: " + message + "\n"),
                (["--json"], json.dumps(
                    {"message": message, "read_failed": True}) + "\n", ""),
            ):
                with self.subTest(code=code, flags=flags):
                    self.assertEqual(
                        self._run_with(MemoryError("x"), lambda: _main(
                            "run", "--allowed", PY, "--workdir", wd,
                            "--timeout", "60", *flags, "--", PY, "-c", code)),
                        (2, expected_out, expected_err))


class CommandLineTests(unittest.TestCase):
    def _check(self, key, *args):
        """Exit code 2 with one JSON object, and the same as text."""
        argv = ["run", "--workdir", support.new_workdir()]
        rc, out, _ = _main(*argv, "--json", *args)
        self.assertEqual(rc, 2, out)
        doc = json.loads(out)
        self.assertIs(doc[key], True)
        self.assertTrue(doc["message"])
        rc, out, err = _main(*argv, *args)
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("saferun: " + key.replace("_", " "), err)
        return doc

    def test_missing_program(self):
        self._check("spawn_failed", "--allowed", "nosuchtool",
                    "--", "nosuchtool")

    def test_message_is_printable_ascii(self):
        name = "nosuch" + chr(0x200B)
        rc, _, err = _main("run", "--workdir", support.new_workdir(),
                           "--allowed", name, "--", name)
        self.assertEqual(rc, 2)
        self.assertIn("nosuch<U+200B>", err)

    def test_null_byte_in_an_argument(self):
        self._check("spawn_failed", "--allowed", PY, "--", PY, "a\x00b")

    def test_bad_env(self):
        with mock.patch("saferun.cli.SafeRunner", functools.partial(
                SafeRunner, env={"PATH": None})):
            self._check("spawn_failed", "--allowed", PY, "--", PY)

    def test_output_limit(self):
        self._check(
            "over_limit", "--allowed", PY, "--timeout", "20",
            "--max-output-bytes", "10", "--kill-on-output-cap",
            "--", PY, "-c", "while True: print('x' * 999)",
        )

    def test_timeout(self):
        self._check("timed_out", "--allowed", PY, "--timeout", "0.5",
                    "--", PY, "-c", "import time; time.sleep(60)")

    def test_refusal(self):
        doc = self._check("refused", "--allowed", PY, "--", "rm")
        self.assertEqual(doc["scan"]["verdict"], "unhealthy")


class PolicyTests(unittest.TestCase):
    def test_timeout_keeps_the_output(self):
        e, _ = support.run_into_timeout(lambda timeout_sec: SafeRunner(
            [PY], support.new_workdir(), timeout_sec=timeout_sec,
        ).run([
            PY, "-c",
            "import time; print('before', flush=True); time.sleep(60)",
        ]), b"before")
        self.assertEqual(e.result.stdout.strip(), b"before")
        self.assertTrue(e.result.killed)

    def test_string_as_allowlist_is_a_type_error(self):
        for allowed in ("git", b"git"):
            with self.subTest(allowed=allowed):
                with self.assertRaises(TypeError):
                    SafeRunner(allowed, support.new_workdir())

    @unittest.skipUnless(os.name == "nt", "SystemRoot is a Windows variable")
    def test_explicit_env_gets_system_root(self):
        code = "import os; print(os.environ.get('SystemRoot'))"
        for env, expected in (
            ({"X": "1"}, os.environ["SystemRoot"]),
            ({"SYSTEMROOT": os.environ["SystemRoot"].upper()},
             os.environ["SystemRoot"].upper()),
        ):
            with self.subTest(env=env):
                r = SafeRunner(
                    [PY], support.new_workdir(), env=env, timeout_sec=20,
                ).run([PY, "-c", code])
                self.assertEqual(
                    r.stdout.decode("ascii").strip(), expected)


if __name__ == "__main__":
    unittest.main()
