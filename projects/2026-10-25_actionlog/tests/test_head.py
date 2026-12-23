"""The .head sidecar and the head that a caller keeps elsewhere."""

from __future__ import annotations

import json
import os
import unittest

from tests import support

from actionlog import ActionLog, Verdict
from actionlog.log import _canonical_bytes


class SidecarTests(unittest.TestCase):
    def test_missing_sidecar(self):
        path = support.seeded_log(2)
        self.assertTrue(ActionLog(path=path).verify(require_head=True).ok)
        os.unlink(path + ".head")
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-011"])
        self.assertEqual(v.scan.verdict, Verdict.NEEDS_ATTENTION)
        self.assertEqual(support.run_main("verify", path)[0], 1)

        v = ActionLog(path=path).verify(require_head=True)
        self.assertEqual(support.rule_ids(v), ["AL-011"])
        self.assertEqual(v.scan.verdict, Verdict.UNHEALTHY)
        self.assertEqual(
            support.run_main("verify", "--require-head", path)[0], 2)

    def test_empty_file_needs_no_sidecar(self):
        path = support.new_log_path()
        support.write_bytes(path, b"")
        self.assertTrue(ActionLog(path=path).verify(require_head=True).ok)

    def test_lagging_sidecar(self):
        path = support.seeded_log(2)
        one_behind = support.read_bytes(path + ".head")
        log = ActionLog(path=path, clock=support.FixedClock(2))
        log.append("c", {})
        support.write_bytes(path + ".head", one_behind)
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-013"])
        self.assertEqual(v.scan.verdict, Verdict.NEEDS_ATTENTION)

        # Two records behind is no interrupted append.
        log.append("d", {})
        support.write_bytes(path + ".head", one_behind)
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-004"])

        # The right number with a wrong hash is none either.
        support.write_bytes(path + ".head", _canonical_bytes(
            {"seq": 2, "self_hash": "a" * 64}))
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-004"])

    def test_unreadable_sidecar(self):
        for data in (b"[]", b"5", b"null", b"", b"\xff", b"{}", b"{",
                     b"[" * 100000, b'{"self_hash":"a","seq":true}'):
            with self.subTest(data=data[:30]):
                path = support.seeded_log(1)
                support.write_bytes(path + ".head", data)
                rc, out, err = support.run_main("verify", path)
                self.assertEqual((rc, err), (2, ""))
                self.assertIn("AL-004", out)


class AnchorTests(unittest.TestCase):
    def test_old_anchor_passes_on_a_longer_log(self):
        path = support.new_log_path()
        log = ActionLog(path=path, clock=support.FixedClock())
        self.assertIsNone(log.head_token())
        rec = log.append("a", {})
        token = log.head_token()
        self.assertEqual(token, "0:" + rec.self_hash)
        log.append("b", {})
        for anchor in (token, rec.self_hash, log.head_token()):
            v = ActionLog(path=path).verify(expected_head=anchor)
            self.assertTrue(v.ok, v.break_detail)
            self.assertEqual(support.run_main(
                "verify", path, "--expect-head", anchor)[0], 0)
        self.assertEqual(v.head, log.head_token())
        self.assertEqual(ActionLog(path=path).head_token(), v.head)

    def test_shortened_log_with_rewritten_sidecar(self):
        path = support.seeded_log(2)
        shorter = support.snapshot(path)
        log = ActionLog(path=path, clock=support.FixedClock(2))
        log.append("c", {})
        token = log.head_token()
        for p, data in zip((path, path + ".head"), shorter):
            support.write_bytes(p, data)

        # Nothing in the two files shows the deletion.
        self.assertTrue(ActionLog(path=path).verify().ok)
        for anchor in (token, token.split(":")[1]):
            v = ActionLog(path=path).verify(expected_head=anchor)
            self.assertEqual(support.rule_ids(v), ["AL-012"])
            self.assertEqual(v.scan.verdict, Verdict.UNHEALTHY)
        self.assertEqual(support.run_main(
            "verify", path, "--expect-head", token)[0], 2)

    def test_anchor_that_names_nothing(self):
        path = support.seeded_log(2)
        token = ActionLog(path=path).head_token()
        wrong_number = "0:" + token.split(":")[1]
        for anchor in (wrong_number, "", "1:", "nonsense"):
            with self.subTest(anchor=anchor):
                v = ActionLog(path=path).verify(expected_head=anchor)
                self.assertEqual(support.rule_ids(v), ["AL-012"])

    def test_deleted_log(self):
        v = ActionLog(path=support.new_log_path()).verify(
            expected_head="0:" + "a" * 64)
        self.assertEqual(support.rule_ids(v), ["AL-012"])

    def test_in_memory_log(self):
        log = ActionLog(clock=support.FixedClock())
        log.append("a", {})
        self.assertTrue(log.verify(require_head=True).ok)
        self.assertTrue(log.verify(expected_head=log.head_token()).ok)
        self.assertFalse(log.verify(expected_head="0:0").ok)

    def test_cli_prints_the_head(self):
        path = support.seeded_log(2)
        token = ActionLog(path=path).head_token()
        self.assertIn("head: " + token + "\n",
                      support.run_main("verify", path)[1])
        doc = json.loads(support.run_main("verify", "--json", path)[1])
        self.assertEqual(doc["head"], token)


if __name__ == "__main__":
    unittest.main()
