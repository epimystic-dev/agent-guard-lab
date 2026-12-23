"""The file that was checked is the file that runs."""

from __future__ import annotations

import os
import shutil
import unittest

from tests import support

from saferun import RunRefused, RunSpawnFailed, SafeRunner, Verdict
from saferun.rules import resolve_argv0


WINDOWS = os.name == "nt"


def _plant(folder: str, name: str) -> str:
    """Put a harmless program into ``folder`` and return its path."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name)
    if WINDOWS:
        path += ".exe"
        shutil.copyfile(os.path.join(
            os.environ["SystemRoot"], "System32", "hostname.exe"), path)
    else:
        with open(path, "w", encoding="ascii") as f:
            f.write("#!/bin/sh\necho planted\n")
        os.chmod(path, 0o755)
    return path


def _ids(scan):
    return [f.rule_id for f in scan.findings]


class PlantedProgramTests(unittest.TestCase):
    def setUp(self):
        self.wd = support.new_workdir()
        self.outside = support.new_workdir()

    def test_path_into_the_workdir_is_refused(self):
        _plant(self.wd, "git")
        _plant(os.path.join(self.wd, "tools"), "git")
        inside = os.path.join(os.path.abspath(self.wd), "git")
        spellings = ["./git", "tools/git", inside]
        if WINDOWS:
            drive = os.path.splitdrive(inside)[0]
            spellings += [
                ".\\git", "tools\\git", "/abs/git", "\\abs\\git",
                drive + "git", "\\\\?\\" + inside,
                inside.replace("\\", "/"),
            ]
        path_entry = os.path.join(self.outside, "other")
        for allowed in (["git"], ["git", path_entry]):
            for cmd in spellings:
                with self.subTest(cmd=cmd, allowed=allowed):
                    runner = SafeRunner(allowed, self.wd)
                    scan = runner.verify([cmd])
                    self.assertEqual(_ids(scan), ["SR-013"])
                    self.assertEqual(scan.verdict, Verdict.UNHEALTHY)
                    with self.assertRaises(RunRefused):
                        runner.run([cmd])

    def test_name_found_on_a_path_inside_the_workdir_is_refused(self):
        folder = os.path.join(os.path.abspath(self.wd), "bin")
        _plant(folder, "plantedtool")
        runner = SafeRunner(["plantedtool"], self.wd, env={"PATH": folder})
        self.assertEqual(_ids(runner.verify(["plantedtool"])), ["SR-013"])

    def test_bare_name_is_not_taken_from_the_current_directory(self):
        _plant(self.wd, "plantedtool")
        for env in (None, {"PATH": "." + os.pathsep + os.pathsep}):
            runner = SafeRunner(["plantedtool"], self.wd, env=env)
            before = os.getcwd()
            os.chdir(self.wd)
            try:
                with self.assertRaises(RunSpawnFailed):
                    runner.run(["plantedtool"])
            finally:
                os.chdir(before)

    @unittest.skipIf(WINDOWS, "links need a privilege on Windows")
    def test_link_in_the_workdir_to_an_outside_program_is_refused(self):
        real = _plant(self.outside, "real")
        link = os.path.join(self.wd, "git")
        os.symlink(real, link)
        self.assertEqual(
            _ids(SafeRunner(["git"], self.wd).verify([link])), ["SR-013"])

    @unittest.skipIf(WINDOWS, "links need a privilege on Windows")
    def test_outside_link_to_a_program_in_the_workdir_is_refused(self):
        real = _plant(self.wd, "real")
        link = os.path.join(self.outside, "git")
        os.symlink(real, link)
        self.assertEqual(
            _ids(SafeRunner(["git"], self.wd).verify([link])), ["SR-013"])


class AllowedProgramTests(unittest.TestCase):
    def test_absolute_path_outside_the_workdir_runs(self):
        wd = support.new_workdir()
        py = support.python_argv0()
        other = os.path.join(support.new_workdir(), "other")
        # A path entry for another program does not silence SR-010.
        for allowed in ([support.python_basename()],
                        [support.python_basename(), other]):
            with self.subTest(allowed=allowed):
                r = SafeRunner(allowed, wd, timeout_sec=20).run(
                    [py, "-c", "print('ok')"])
                self.assertIn(b"ok", r.stdout)
                self.assertEqual(_ids(r.scan), ["SR-010"])
                self.assertEqual(r.executable, py)

    def test_iterator_runs_with_the_checked_arguments(self):
        py = support.python_argv0()
        argv = [py, "-c", "print('ok')"]
        r = SafeRunner([py], support.new_workdir(), timeout_sec=20).run(
            iter(argv))
        self.assertIn(b"ok", r.stdout)
        self.assertEqual(r.argv, tuple(argv))

    def test_path_entry_is_silent_about_sr010(self):
        py = support.python_argv0()
        scan = SafeRunner([py], support.new_workdir()).verify([py])
        self.assertEqual(_ids(scan), [])

    def test_relative_path_entry_is_taken_from_the_workdir(self):
        wd = os.path.abspath(support.new_workdir())
        tool = _plant(os.path.join(wd, "bin"), "tool")
        runner = SafeRunner(["./bin/tool"], wd, timeout_sec=20)
        r = runner.run(["bin/tool"])
        self.assertEqual(r.rc, 0)
        self.assertTrue(r.stdout.strip())
        self.assertEqual(r.executable, tool)
        self.assertEqual(_ids(r.scan), ["SR-015"])
        self.assertEqual(r.scan.verdict, Verdict.HEALTHY)
        self.assertEqual(_ids(runner.verify(["bin/other"])),
                         ["SR-002", "SR-015"])

    def test_path_entry_outside_the_workdir_is_silent_about_sr015(self):
        tool = _plant(support.new_workdir(), "tool")
        scan = SafeRunner([tool], support.new_workdir()).verify([tool])
        self.assertEqual(_ids(scan), [])


class ResolveTests(unittest.TestCase):
    def test_first_absolute_entry_wins(self):
        a = os.path.abspath(support.new_workdir())
        b = os.path.abspath(support.new_workdir())
        _plant(b, "tool")
        self.assertEqual(
            resolve_argv0("tool", a, os.pathsep.join(["", ".", a, b])),
            os.path.join(b, "tool.exe" if WINDOWS else "tool"),
        )
        self.assertIsNone(resolve_argv0("tool", b, a))

    def test_relative_path_is_joined_to_the_workdir(self):
        wd = support.new_workdir()
        self.assertEqual(
            resolve_argv0("./x.y", wd, ""),
            os.path.join(os.path.abspath(wd), "x.y"),
        )


if __name__ == "__main__":
    unittest.main()
