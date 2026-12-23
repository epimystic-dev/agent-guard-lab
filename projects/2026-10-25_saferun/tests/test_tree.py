"""Nothing that a run started outlives the run."""

from __future__ import annotations

import os
import time
import unittest
from unittest import mock

from tests import support

from saferun import RunOverLimit, RunSpawnFailed, SafeRunner


# Writes a byte to a file ten times a second, for at most 30 s.
_BEAT = (
    "import sys, time\n"
    "for _ in range(300):\n"
    "    open(sys.argv[1], 'a').write('x')\n"
    "    time.sleep(0.1)\n"
)

# Starts the program above without the pipes and waits for its first
# byte.
_START_BEAT = (
    "import os, subprocess, sys, time\n"
    "if os.path.exists('beat'):\n"
    "    os.remove('beat')\n"
    "subprocess.Popen([sys.executable, '-c', " + repr(_BEAT) + ", 'beat'],\n"
    "                 stdout=subprocess.DEVNULL,\n"
    "                 stderr=subprocess.DEVNULL)\n"
    "while not os.path.exists('beat'):\n"
    "    time.sleep(0.05)\n"
    "print('started', flush=True)\n"
)

# Starts a program that holds the pipes open for 40 s.
_HOLD_PIPES = (
    "import subprocess, sys, time\n"
    "subprocess.Popen([sys.executable, '-c',\n"
    "                  'import time; time.sleep(40)'])\n"
    "print('started', time.time(), flush=True)\n"
)


def _ids(scan):
    return [f.rule_id for f in scan.findings]


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.wd = support.new_workdir()

    def _run(self, code, **kwargs):
        kwargs.setdefault("timeout_sec", 30)
        py = support.python_argv0()
        return SafeRunner([py], self.wd, **kwargs).run([py, "-c", code])

    def _beats(self):
        # Not os.path.getsize: on Windows the size of a file whose writer
        # was killed can lag behind its contents.
        with open(os.path.join(self.wd, "beat"), encoding="ascii") as f:
            return len(f.read())

    def _assert_stopped(self):
        before = self._beats()
        time.sleep(1.0)
        self.assertEqual(self._beats(), before, "still running")

    def test_timeout_stops_the_grandchild(self):
        e, _ = support.run_into_timeout(
            lambda timeout_sec: self._run(
                _START_BEAT + "time.sleep(60)\n", timeout_sec=timeout_sec),
            b"started",
        )
        self.assertTrue(e.result.contained)
        self._assert_stopped()

    def test_output_limit_stops_the_grandchild(self):
        with self.assertRaises(RunOverLimit) as cx:
            self._run(
                _START_BEAT + "while True:\n    print('x' * 999)\n",
                max_output_bytes=100, kill_on_output_cap=True,
            )
        self.assertEqual(len(cx.exception.result.stdout), 100)
        self._assert_stopped()

    def test_normal_exit_stops_the_grandchild(self):
        r = self._run(_START_BEAT)
        self.assertEqual(r.rc, 0, r.stderr)
        self.assertFalse(r.killed)
        self.assertTrue(r.contained)
        self.assertNotIn("SR-014", _ids(r.scan))
        self._assert_stopped()

    def test_open_pipes_do_not_delay_a_normal_exit(self):
        r = self._run(_HOLD_PIPES)
        returned = time.time()
        word, printed = r.stdout.split()
        self.assertEqual(word, b"started")
        self.assertLess(returned - float(printed), 10)

    def test_open_pipes_do_not_delay_a_timeout(self):
        for contain in (True, False):
            with self.subTest(contain_tree=contain):
                e, timeout_sec = support.run_into_timeout(
                    lambda timeout_sec: self._run(
                        _HOLD_PIPES + "time.sleep(60)\n",
                        timeout_sec=timeout_sec, contain_tree=contain,
                    ), b"started",
                )
                self.assertLess(e.result.elapsed_sec, timeout_sec + 10)

    def test_contain_tree_false_reports_sr014(self):
        r = self._run(_START_BEAT, contain_tree=False)
        self.assertFalse(r.contained)
        self.assertEqual(_ids(r.scan), ["SR-004", "SR-014"])
        before = self._beats()
        time.sleep(1.0)
        self.assertGreater(self._beats(), before)


@unittest.skipUnless(os.name == "nt", "job objects are a Windows feature")
class JobObjectTests(unittest.TestCase):
    def _run(self):
        py = support.python_argv0()
        return SafeRunner(
            [py], support.new_workdir(), timeout_sec=20,
        ).run([py, "-c", "print('ok')"])

    def test_threads_are_resumed_without_the_undocumented_call(self):
        for stand_in in (None, lambda handle: -1):
            with self.subTest(stand_in=stand_in):
                with mock.patch("saferun._winjob._NtResumeProcess", stand_in):
                    r = self._run()
                self.assertIn(b"ok", r.stdout)
                self.assertTrue(r.contained)

    def test_run_goes_ahead_without_a_job(self):
        for name in ("_CreateJobObject", "_SetInformationJobObject",
                     "_AssignProcessToJobObject"):
            with self.subTest(name=name):
                with mock.patch("saferun._winjob." + name,
                                lambda *args: None):
                    r = self._run()
                self.assertIn(b"ok", r.stdout)
                self.assertFalse(r.contained)
                self.assertEqual(_ids(r.scan), ["SR-014"])

    def test_child_that_cannot_be_resumed_is_a_failed_start(self):
        with mock.patch("saferun._winjob._resume", lambda proc: False):
            with self.assertRaises(RunSpawnFailed):
                self._run()


if __name__ == "__main__":
    unittest.main()
