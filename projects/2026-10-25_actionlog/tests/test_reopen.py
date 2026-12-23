"""An append must never cover up what happened to the file before it."""

from __future__ import annotations

import json
import os
import unittest

from tests import support

from actionlog import ActionLog, LogError, LogIntegrityError
from actionlog.log import MAX_DEPTH, _canonical_bytes


def _drop_last_record(path: str) -> None:
    lines = support.read_bytes(path).splitlines(True)
    support.write_bytes(path, b"".join(lines[:-1]))


def _rewrite_head(path: str) -> None:
    """Make the sidecar match the file, as a careful intruder would."""
    last = list(ActionLog(path=path).records())[-1]
    support.write_bytes(path + ".head", _canonical_bytes(
        {"seq": last.seq, "self_hash": last.self_hash}))


class ReopenTests(unittest.TestCase):
    def _assert_refused(self, log, path):
        before = support.snapshot(path)
        with self.assertRaises(LogIntegrityError) as caught:
            log.append("later", {})
        self.assertEqual(support.snapshot(path), before)
        self.assertFalse(caught.exception.result.ok)
        return caught.exception.result

    def test_append_after_deleted_tail_is_refused(self):
        path = support.seeded_log(3)
        _drop_last_record(path)
        result = self._assert_refused(ActionLog(path=path), path)
        self.assertEqual(support.rule_ids(result), ["AL-004"])

        # The deletion is still visible, and the log can be inspected.
        self.assertEqual(
            support.rule_ids(ActionLog(path=path).verify()), ["AL-004"])
        rc, out, _err = support.run_main("show", path)
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.splitlines()), 2)

    def test_cli_append_prints_the_finding(self):
        path = support.seeded_log(3)
        _drop_last_record(path)
        before = support.snapshot(path)
        rc, out, err = support.run_main("append", path, "--action", "a")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("AL-004", err)
        self.assertEqual(support.snapshot(path), before)

    def test_shortened_while_open_is_refused(self):
        for rewrite_head in (False, True):
            with self.subTest(rewrite_head=rewrite_head):
                path = support.new_log_path()
                log = ActionLog(path=path, clock=support.FixedClock())
                for i in range(3):
                    log.append("evt", {"i": i})
                _drop_last_record(path)
                if rewrite_head:
                    _rewrite_head(path)
                result = self._assert_refused(log, path)
                self.assertIn("AL-012", support.rule_ids(result))

    def test_shortened_between_open_and_first_append_is_refused(self):
        path = support.seeded_log(3)
        log = ActionLog(path=path)
        _drop_last_record(path)
        _rewrite_head(path)
        self._assert_refused(log, path)

    def test_deleted_file_with_sidecar_left_is_refused(self):
        path = support.seeded_log(2)
        os.unlink(path)
        result = self._assert_refused(ActionLog(path=path), path)
        self.assertEqual(support.rule_ids(result), ["AL-004"])

    def test_changed_sidecar_while_open_is_refused(self):
        path = support.new_log_path()
        log = ActionLog(path=path, clock=support.FixedClock())
        log.append("a", {})
        log.append("b", {})
        support.write_bytes(path + ".head", b"[]")
        result = self._assert_refused(log, path)
        self.assertEqual(support.rule_ids(result), ["AL-004"])

    def test_edited_record_is_refused(self):
        path = support.seeded_log(3)
        support.write_bytes(path, support.read_bytes(path).replace(
            b"evt-1", b"evt-X"))
        result = self._assert_refused(ActionLog(path=path), path)
        self.assertEqual(support.rule_ids(result), ["AL-001"])

    def test_forged_growth_while_open_is_refused(self):
        path = support.new_log_path()
        log = ActionLog(path=path, clock=support.FixedClock())
        log.append("a", {})
        with open(path, "ab") as f:
            f.write(b"\n")
        result = self._assert_refused(log, path)
        self.assertEqual(support.rule_ids(result), ["AL-007"])

    def test_untouched_log_continues(self):
        path = support.seeded_log(3)
        log = ActionLog(path=path, clock=support.FixedClock(3))
        log.append("d", {})
        log.append("e", {})
        v = ActionLog(path=path).verify()
        self.assertTrue(v.ok, v.break_detail)
        self.assertEqual(v.n_records, 5)


class DamagedFileTests(unittest.TestCase):
    """verify and show exist to judge damaged files, so no damage may
    crash them."""

    DAMAGE = (
        ("number", b"5\n"),
        ("null", b"null\n"),
        ("array", b"[]\n"),
        ("string", b'"x"\n'),
        ("empty object", b"{}\n"),
        ("invalid utf-8", b'{"seq":\xff}\n'),
        ("nul", b"\x00\n"),
        ("byte order mark", b"\xef\xbb\xbf{}\n"),
        ("utf-16", '{"seq":0}\n'.encode("utf-16")),
        ("nested", b"[" * 100000 + b"\n"),
        ("long number", b"9" * 5000 + b"\n"),
        ("boolean seq", b'{"action":"a","payload":{},"prev_hash":"",'
                        b'"self_hash":"","seq":false,"ts":""}\n'),
    )

    def test_verify_and_show_report_the_line(self):
        for name, line in self.DAMAGE:
            with self.subTest(damage=name):
                path = support.seeded_log(1)
                support.write_bytes(path, support.read_bytes(path) + line)
                rc, out, err = support.run_main("verify", path)
                self.assertEqual((rc, err), (2, ""))
                want = ("AL-009" if name in ("empty object", "boolean seq")
                        else "AL-008")
                self.assertIn(want, out)
                self.assertIn("n_records: 1\n", out)

                rc, out, err = support.run_main("show", path)
                self.assertEqual((rc, err), (1, ""))
                self.assertIn("seq=0 ", out)
                self.assertIn("line 2: damaged\n", out)

    def test_show_continues_behind_a_damaged_line(self):
        path = support.seeded_log(3)
        lines = support.read_bytes(path).splitlines(True)
        lines[1] = b"{}\n"
        support.write_bytes(path, b"".join(lines))
        rc, out, _err = support.run_main("show", path)
        self.assertEqual(rc, 1)
        self.assertEqual([l.split()[0] for l in out.splitlines()],
                         ["seq=0", "line", "seq=2"])

    def test_show_json_with_records_that_json_cannot_write(self):
        # Python reads a NaN and, on some systems, nests deeper than it
        # can write again. The limit on nesting is ours, so that every
        # system gives the same answer.
        for value in (b"NaN", b'{"a":' * 7000 + b"1" + b"}" * 7000):
            with self.subTest(value=value[:5]):
                path = support.seeded_log(2)
                support.write_bytes(path, support.read_bytes(path).replace(
                    b'"i":1', b'"i":' + value))
                rc, out, err = support.run_main("show", "--json", path)
                self.assertEqual(rc, 1)
                self.assertEqual([r["seq"] for r in json.loads(out)], [0])
                self.assertEqual(err, "line 2: damaged\n")
                self.assertEqual(support.run_main("verify", path)[0], 2)

    def test_the_limit_on_nesting_is_the_same_everywhere(self):
        def nested(levels, inner=1):
            for _ in range(levels):
                inner = {"a": inner}
            return inner

        path = support.seeded_log(1)
        log = ActionLog(path=path)
        log.append("deep", nested(MAX_DEPTH))
        log.append("text", {"t": "[{" * 5000, "u": '\\"[' * 2000})
        self.assertEqual(support.run_main("verify", path)[0], 0)
        before = support.read_bytes(path)
        for payload in (nested(MAX_DEPTH + 1), {"a": [nested(MAX_DEPTH - 1)]}):
            with self.assertRaises(LogError) as caught:
                log.append("deeper", payload)
            self.assertIn("500 levels", str(caught.exception))
        self.assertEqual(support.read_bytes(path), before)
        self.assertEqual(len(list(ActionLog(path=path).records())), 3)

        deeper = before.replace(b'{"a":1}', b'{"a":{"a":1}}')
        self.assertNotEqual(deeper, before)
        support.write_bytes(path, deeper)
        rc, out, _err = support.run_main("verify", path)
        self.assertEqual(rc, 2)
        self.assertIn("AL-008", out)

    def test_show_json_keeps_stdout_parseable(self):
        path = support.seeded_log(2)
        support.write_bytes(path, b"5\n" + support.read_bytes(path))
        rc, out, err = support.run_main("show", "--json", path)
        self.assertEqual(rc, 1)
        self.assertEqual(
            [r["seq"] for r in json.loads(out)], [0, 1])
        self.assertEqual(err, "line 1: damaged\n")

    def test_records_names_the_first_damaged_line(self):
        path = support.seeded_log(3)
        lines = support.read_bytes(path).splitlines(True)
        lines[1] = b"\xff\n"
        support.write_bytes(path, b"".join(lines))
        seen = []
        with self.assertRaises(LogError) as caught:
            for record in ActionLog(path=path).records():
                seen.append(record.seq)
        self.assertEqual(seen, [0])
        self.assertIn("line 2", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
