"""Several objects, threads and processes share one file."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest

from tests import support

from actionlog import ActionLog, LogError, LogLockTimeout
from actionlog._lock import FileLock


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Two objects with two threads each, 50 records per thread.
_WRITER = """
import sys, threading
from actionlog import ActionLog

def work(log, name):
    for i in range(50):
        log.append(name, {"i": i})

threads = []
for obj in range(2):
    log = ActionLog(sys.argv[1], lock_timeout=100)
    for t in range(2):
        name = "-".join((sys.argv[2], str(obj), str(t)))
        threads.append(threading.Thread(target=work, args=(log, name)))
for t in threads:
    t.start()
for t in threads:
    t.join()
"""


class SharedFileTests(unittest.TestCase):
    def test_two_objects_take_turns(self):
        path = support.new_log_path()
        clock = support.FixedClock()
        a = ActionLog(path=path, clock=clock)
        b = ActionLog(path=path, clock=clock)
        for log in (a, b, b, a, a, b):
            log.append("x", {})
        self.assertEqual(a.append("y", {}).seq, 6)
        v = ActionLog(path=path).verify()
        self.assertTrue(v.ok, v.break_detail)
        self.assertEqual(v.n_records, 7)

    def test_two_processes_with_threads(self):
        path = support.new_log_path()
        env = os.environ.copy()
        env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
        writers = [
            subprocess.Popen(
                [sys.executable, "-c", _WRITER, path, name],
                stderr=subprocess.PIPE, env=env,
            ) for name in ("p", "q")
        ]
        for w in writers:
            _out, err = w.communicate(timeout=120)
            self.assertEqual((w.returncode, err), (0, b""))

        v = ActionLog(path=path).verify()
        self.assertTrue(v.ok, v.break_detail)
        self.assertEqual(v.n_records, 400)
        # Every writer's records are there, each once and in order.
        seen = {}
        for r in ActionLog(path=path).records():
            seen.setdefault(r.action, []).append(r.payload["i"])
        self.assertEqual(len(seen), 8)
        for numbers in seen.values():
            self.assertEqual(numbers, list(range(50)))


class LockTests(unittest.TestCase):
    def test_append_gives_up_after_the_timeout(self):
        path = support.seeded_log(1)
        before = support.snapshot(path)
        log = ActionLog(path=path, lock_timeout=0.1)
        with FileLock(path, 1):
            started = time.monotonic()
            with self.assertRaises(LogLockTimeout) as caught:
                log.append("a", {})
            self.assertGreaterEqual(time.monotonic() - started, 0.09)
            with self.assertRaises(LogLockTimeout):
                ActionLog.recover(path, lock_timeout=0)
        self.assertIsInstance(caught.exception, LogError)
        self.assertEqual(support.snapshot(path), before)
        # The lock is free again, and the object is still usable.
        self.assertEqual(log.append("a", {}).seq, 1)

    def test_lock_is_released_after_an_error(self):
        path = support.new_log_path()
        with self.assertRaises(ZeroDivisionError):
            with FileLock(path, 0):
                1 / 0
        with FileLock(path, 0):
            pass


if __name__ == "__main__":
    unittest.main()
