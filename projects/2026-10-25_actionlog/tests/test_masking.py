"""A harmless finding must not hide a serious one behind it."""

from __future__ import annotations

import unittest

from tests import support

from actionlog import ActionLog, TamperKind, Verdict


class MaskingTests(unittest.TestCase):
    def test_blank_line_does_not_hide_an_edit(self):
        path = support.seeded_log(3)
        support.write_bytes(path, b"\n" + support.read_bytes(path).replace(
            b"evt-1", b"evt-X"))
        v = ActionLog(path=path).verify()
        # HIGH first, although the blank line comes first in the file.
        self.assertEqual(support.rule_ids(v), ["AL-001", "AL-007"])
        self.assertEqual(v.break_kind, TamperKind.HASH_MISMATCH)
        self.assertEqual(v.break_seq, 1)
        self.assertEqual(v.n_records, 1)
        self.assertEqual(v.scan.verdict, Verdict.UNHEALTHY)
        self.assertEqual(support.run_main("verify", path)[0], 2)

    def test_stray_bytes_do_not_hide_a_deletion(self):
        path = support.seeded_log(3)
        lines = support.read_bytes(path).splitlines(True)
        support.write_bytes(path, b"".join(lines[:2]) + b"stray")
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-004", "AL-005"])
        self.assertEqual(support.run_main("verify", path)[0], 2)

    def test_foreign_genesis_does_not_hide_a_deletion(self):
        # A chain that starts in the middle of another one: AL-006 for
        # its first record, and the walk goes on.
        path = support.seeded_log(3)
        raw = support.read_bytes(path)
        first = raw.splitlines(True)[0]
        d = support.reseal(first, prev_hash="a" * 64)
        support.write_bytes(path, d + b"\n")
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-004", "AL-006"])

    def test_blank_line_alone_stays_a_warning(self):
        path = support.seeded_log(3)
        support.write_bytes(path, support.read_bytes(path) + b"\n\n")
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-007", "AL-007"])
        self.assertEqual(v.n_records, 3)
        self.assertEqual(support.run_main("verify", path)[0], 1)

    def test_walk_ends_at_the_first_high_finding(self):
        path = support.seeded_log(4)
        raw = support.read_bytes(path)
        support.write_bytes(path, raw.replace(b"evt-1", b"evt-X").replace(
            b"evt-2", b"evt-Y"))
        self.assertEqual(
            support.rule_ids(ActionLog(path=path).verify()), ["AL-001"])


if __name__ == "__main__":
    unittest.main()
