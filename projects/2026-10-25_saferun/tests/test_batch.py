"""Windows hands batch files to cmd.exe, which interprets arguments.

The rules are tested on every platform; the runs only on Windows.
"""

from __future__ import annotations

import os
import unittest

from tests import support

from saferun import RunRefused, SafeRunner, Verdict
from saferun.rules import shape_check


NAMES = ("tool.cmd", "TOOL.CMD", "tool.bat.", "tool.bat ", "tool.bat. .")
UNSAFE = '&|<>^%!()"\n\r\t\x00\x1f'


def _scan(argv, platform):
    return shape_check(
        argv=argv,
        allowed_commands=[argv[0]],
        workdir=support.new_workdir(),
        timeout_sec=5.0,
        max_output_bytes=4096,
        env_passthrough=False,
        platform=platform,
        search_path="",
    )


def _ids(scan):
    return [f.rule_id for f in scan.findings]


class BatchRuleTests(unittest.TestCase):
    def test_unsafe_argument_fires_sr011(self):
        for name in NAMES:
            for c in UNSAFE:
                with self.subTest(name=name, c=c):
                    scan = _scan([name, "ok", "a" + c + "b"], "nt")
                    self.assertEqual(scan.verdict, Verdict.UNHEALTHY)
                    self.assertEqual(
                        [f.where for f in scan.findings
                         if f.rule_id == "SR-011"],
                        ["argv[2]"],
                    )
                    self.assertNotIn("SR-012", _ids(scan))

    def test_one_finding_per_argument(self):
        scan = _scan(["tool.cmd", "(&)", "ok", "%x%"], "nt")
        self.assertEqual(_ids(scan).count("SR-011"), 2)

    def test_clean_arguments_fire_sr012(self):
        for name in NAMES:
            with self.subTest(name=name):
                scan = _scan([name, "install", "a b", "--x=1,2;3"], "nt")
                self.assertNotIn("SR-011", _ids(scan))
                self.assertIn("SR-012", _ids(scan))
                self.assertEqual(scan.verdict, Verdict.NEEDS_ATTENTION)

    def test_path_that_cmd_exe_would_expand_fires_sr011(self):
        path = os.path.join(support.new_workdir(), "%TEMP%", "tool.cmd")
        scan = _scan([path], "nt")
        self.assertIn("SR-011", _ids(scan))

    def test_neither_fires_on_posix(self):
        for name in NAMES:
            for arg in ("a&b", "ok"):
                with self.subTest(name=name, arg=arg):
                    ids = _ids(_scan([name, arg], "posix"))
                    self.assertNotIn("SR-011", ids)
                    self.assertNotIn("SR-012", ids)

    def test_neither_fires_for_other_programs(self):
        for name in ("tool.exe", "tool", "bat", "tool.bat.exe"):
            with self.subTest(name=name):
                ids = _ids(_scan([name, "a&b"], "nt"))
                self.assertNotIn("SR-011", ids)
                self.assertNotIn("SR-012", ids)


@unittest.skipUnless(os.name == "nt", "batch files are a Windows feature")
class BatchRunTests(unittest.TestCase):
    def _batch(self, folder, text):
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "t.cmd")
        with open(path, "w", encoding="ascii") as f:
            f.write("@echo " + text + " %*\n")
        return path

    def test_second_command_is_refused(self):
        tool = self._batch(support.new_workdir(), "GOOD")
        runner = SafeRunner([tool], support.new_workdir(), timeout_sec=20)
        for cmd in (tool, tool + ".", tool + " "):
            with self.subTest(cmd=cmd):
                with self.assertRaises(RunRefused) as cx:
                    runner.run([cmd, "x&echo.SECOND"])
                self.assertIn("SR-011", _ids(cx.exception.scan))

    def test_path_that_windows_cleans_up_is_still_a_batch_file(self):
        """Windows starts t.cmd for each of these absolute paths."""
        tool = self._batch(os.path.abspath(support.new_workdir()), "GOOD")
        runner = SafeRunner([tool], support.new_workdir(), timeout_sec=60)
        for prefix in ("", "\\\\?\\"):
            for end in ("\\.", "/.", ".\\.", " /.", "/./.", "\\\\."):
                cmd = prefix + tool + end
                with self.subTest(cmd=cmd):
                    with self.assertRaises(RunRefused) as cx:
                        runner.run([cmd, "x&echo.SECOND"])
                    self.assertIn("SR-011", _ids(cx.exception.scan))
                    self.assertIn(
                        "SR-012", _ids(runner.verify([cmd, "ok"])))
        r = runner.run([tool + "\\.", "ok"])
        self.assertEqual(r.stdout.strip(), b"GOOD ok")
        self.assertEqual(r.executable, tool)

    def test_clean_arguments_run_from_an_awkward_folder(self):
        for folder in ("plain", "with space (x86)", "a&b"):
            with self.subTest(folder=folder):
                tool = self._batch(
                    os.path.join(support.new_workdir(), folder), "GOOD")
                r = SafeRunner(
                    [tool], support.new_workdir(), timeout_sec=20,
                ).run([tool, "a b", "c"])
                self.assertEqual(r.rc, 0, r.stderr)
                self.assertEqual(r.stdout.strip(), b'GOOD "a b" c')
                self.assertEqual(r.argv, (tool, "a b", "c"))

    def test_bare_name_runs_the_checked_file(self):
        """cmd.exe searches the working directory first."""
        wd = support.new_workdir()
        self._batch(wd, "PLANTED")
        folder = os.path.abspath(support.new_workdir())
        tool = self._batch(folder, "GOOD")
        r = SafeRunner(
            ["t.cmd"], wd, timeout_sec=20, env={"PATH": folder},
        ).run(["t.cmd", "x"])
        self.assertEqual(r.stdout.strip(), b"GOOD x")
        self.assertEqual(r.executable, tool)


if __name__ == "__main__":
    unittest.main()
