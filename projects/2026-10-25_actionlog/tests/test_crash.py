"""A crash during an append costs at most the record being written."""

from __future__ import annotations

import hashlib
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from tests import support

from actionlog import ActionLog, LogError, LogIntegrityError, Recovery


class _Crash(Exception):
    pass


class EveryCutTests(unittest.TestCase):
    def setUp(self):
        # Some 200 crashes in a row; flushing each to disk adds
        # nothing to the test but time.
        patch = mock.patch("os.fsync")
        patch.start()
        self.addCleanup(patch.stop)

    def test_every_cut_of_the_last_line(self):
        path = support.seeded_log(2)
        head_before = support.snapshot(path)[1]
        ActionLog(path=path, clock=support.FixedClock(2)).append("c", {})
        whole = support.read_bytes(path)
        start = whole.rindex(b"\n", 0, -1) + 1

        def check(end):
            self._check_cut(whole, start, end, head_before)

        # Each cut has a file of its own, so they can overlap.
        with ThreadPoolExecutor(8) as pool:
            for _ in pool.map(check, range(start, len(whole) + 1)):
                pass

    def _check_cut(self, whole, start, end, head_before):
        fragment = whole[start:end]
        complete = end >= len(whole) - 1
        path = support.new_log_path()
        support.write_bytes(path, whole[:end])
        support.write_bytes(path + ".head", head_before)
        clock = support.FixedClock(3)
        log = ActionLog(path=path, clock=clock)
        want_actions = ["evt-0", "evt-1"]

        if complete:
            self.assertEqual(support.rule_ids(log.verify()), ["AL-013"], end)
            want_actions.append("c")
        elif fragment:
            with self.assertRaises(LogIntegrityError) as caught:
                log.append("next", {})
            self.assertEqual(
                support.rule_ids(caught.exception.result), ["AL-005"], end)
            self.assertEqual(support.snapshot(path),
                             (whole[:end], head_before), end)
            digest = hashlib.sha256(fragment).hexdigest()
            self.assertEqual(
                ActionLog.recover(path, clock=clock),
                Recovery("fragment-removed", len(fragment), digest))
            want_actions.append("log.recovered")

        log.append("next", {})
        after = ActionLog(path=path)
        self.assertTrue(after.verify().ok, end)
        records = after.read()
        self.assertEqual([r.action for r in records],
                         want_actions + ["next"], end)
        if fragment and not complete:
            self.assertEqual(records[2].payload, {
                "dropped_bytes": len(fragment), "dropped_sha256": digest,
            })

    def test_crash_during_the_very_first_append(self):
        path = support.new_log_path()
        ActionLog(path=path, clock=support.FixedClock()).append("a", {})
        whole = support.read_bytes(path)
        for end in (0, 1, len(whole) // 2, len(whole) - 1, len(whole)):
            with self.subTest(end=end):
                path = support.new_log_path()
                log = ActionLog(path=path, clock=support.FixedClock())

                def half_write(data):
                    support.write_bytes(path, data[:end])
                    raise _Crash()

                with mock.patch.object(log, "_write_bytes", half_write):
                    with self.assertRaises(_Crash):
                        log.append("a", {})
                ActionLog.recover(path, clock=support.FixedClock())
                ActionLog(path=path).append("next", {})
                self.assertTrue(ActionLog(path=path).verify().ok)

    def test_crash_between_line_and_sidecar(self):
        # Also in the object that survived: a full disk is no crash.
        path = support.new_log_path()
        log = ActionLog(path=path, clock=support.FixedClock())
        log.append("a", {})
        with mock.patch.object(log, "_write_head", side_effect=_Crash):
            with self.assertRaises(_Crash):
                log.append("b", {})
        self.assertEqual(
            support.rule_ids(ActionLog(path=path).verify()), ["AL-013"])
        log.append("c", {})
        self.assertEqual(
            [r.action for r in ActionLog(path=path).records()],
            ["a", "b", "c"])
        self.assertTrue(ActionLog(path=path).verify().ok)

    def test_second_crash_in_the_same_place(self):
        path = support.seeded_log(2)
        old_head = support.snapshot(path)[1]
        ActionLog(path=path, clock=support.FixedClock(2)).append("c", {})
        support.write_bytes(path + ".head", old_head)

        log = ActionLog(path=path, clock=support.FixedClock(3))
        real = log._write_bytes

        def write_and_crash(data):
            real(data)
            raise _Crash()

        with mock.patch.object(log, "_write_bytes", write_and_crash):
            with self.assertRaises(_Crash):
                log.append("d", {})
        # Not two records behind, which would look like a deletion.
        self.assertEqual(
            support.rule_ids(ActionLog(path=path).verify()), ["AL-013"])


class RecoverTests(unittest.TestCase):
    def test_nothing_to_do(self):
        path = support.seeded_log(2)
        before = support.snapshot(path)
        self.assertEqual(ActionLog.recover(path), Recovery("none", 0, ""))
        self.assertEqual(support.snapshot(path), before)

    def test_missing_file_is_a_first_start(self):
        path = support.new_log_path()
        self.assertEqual(ActionLog.recover(path).action, "none")
        self.assertFalse(os.path.exists(path))

    def test_needs_a_file(self):
        with self.assertRaises(LogError):
            ActionLog.recover("-")

    def test_missing_last_newline(self):
        path = support.seeded_log(2)
        whole, head = support.snapshot(path)
        support.write_bytes(path, whole[:-1])
        self.assertTrue(ActionLog(path=path).verify().ok)
        self.assertEqual(ActionLog.recover(path).action, "newline-added")
        self.assertEqual(support.snapshot(path), (whole, head))

        support.write_bytes(path, whole[:-1])
        ActionLog(path=path, clock=support.FixedClock(2)).append("c", {})
        self.assertEqual(ActionLog(path=path).verify().n_records, 3)

    def test_newline_lost_while_open(self):
        path = support.new_log_path()
        log = ActionLog(path=path, clock=support.FixedClock())
        log.append("a", {})
        support.write_bytes(path, support.read_bytes(path)[:-1])
        log.append("b", {})
        v = ActionLog(path=path).verify()
        self.assertEqual((v.ok, v.n_records), (True, 2))

    def test_head_advanced(self):
        path = support.seeded_log(2)
        old_head = support.snapshot(path)[1]
        ActionLog(path=path, clock=support.FixedClock(2)).append("c", {})
        want = support.snapshot(path)
        support.write_bytes(path + ".head", old_head)
        self.assertEqual(ActionLog.recover(path).action, "head-advanced")
        self.assertEqual(support.snapshot(path), want)

    def test_refuses_anything_that_is_not_a_crash(self):
        def deleted(raw):
            return b"".join(raw.splitlines(True)[:-1]) + b"half"

        cases = (
            ("edited", lambda raw: raw.replace(b"evt-1", b"evt-X")),
            ("deleted and half a line", deleted),
            ("empty line", lambda raw: raw + b"\n"),
        )
        for name, change in cases:
            with self.subTest(case=name):
                path = support.seeded_log(3)
                support.write_bytes(path, change(support.read_bytes(path)))
                before = support.snapshot(path)
                with self.assertRaises(LogIntegrityError):
                    ActionLog.recover(path)
                rc, out, err = support.run_main("recover", path)
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("AL-0", err)
                self.assertEqual(support.snapshot(path), before)

    def test_cli(self):
        path = support.seeded_log(2)
        self.assertEqual(support.run_main("recover", path), (0, "none\n", ""))
        support.write_bytes(path, support.read_bytes(path) + b'{"ac')
        rc, out, _err = support.run_main("recover", path)
        self.assertEqual(rc, 0)
        self.assertEqual(out.splitlines()[:2],
                         ["fragment-removed", "dropped_bytes: 4"])
        self.assertEqual(support.run_main("verify", path)[0], 0)
        self.assertEqual(support.run_main("recover", path + ".no")[0], 2)


if __name__ == "__main__":
    unittest.main()
