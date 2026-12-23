"""One record has one spelling, and what append accepts verifies."""

from __future__ import annotations

import json
import unittest

from tests import support

from actionlog import ActionLog, LogError, TamperKind


class NonCanonicalLineTests(unittest.TestCase):
    """AL-010: the hash is right, but the stored bytes are not."""

    def _one_record(self, payload):
        path = support.new_log_path()
        ActionLog(path=path, clock=support.FixedClock()).append("a", payload)
        return path, support.read_bytes(path)

    def _assert_al010(self, path, line):
        support.write_bytes(path, line)
        v = ActionLog(path=path).verify()
        self.assertEqual(support.rule_ids(v), ["AL-010"], line)
        self.assertEqual(v.break_kind, TamperKind.NON_CANONICAL_LINE)
        self.assertEqual(support.run_main("verify", path)[0], 2)

    def test_repeated_key(self):
        path, raw = self._one_record({"cmd": "ls"})
        self._assert_al010(path, raw.replace(
            b"{", b'{"payload":{"cmd":"forged"},', 1))

    def test_added_space(self):
        path, raw = self._one_record({"cmd": "ls"})
        self._assert_al010(path, raw.replace(b":", b": ", 1))
        self._assert_al010(path, raw.replace(b"\n", b" \n"))

    def test_other_key_order(self):
        path, raw = self._one_record({"cmd": "ls"})
        d = json.loads(raw)
        turned = {k: d[k] for k in reversed(sorted(d))}
        self._assert_al010(path, json.dumps(
            turned, separators=(",", ":")).encode("ascii") + b"\n")

    def test_capital_hex_digits_in_an_escape(self):
        path, raw = self._one_record({"c": chr(0xE9)})
        self.assertIn(b"\\u00e9", raw)
        self._assert_al010(path, raw.replace(b"\\u00e9", b"\\u00E9"))

    def test_nan_token(self):
        path, raw = self._one_record({"n": 1})
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999"):
            with self.subTest(token=token):
                self._assert_al010(path, raw.replace(
                    b'"n":1', b'"n":' + token))

    def test_windows_line_endings_are_clean(self):
        path = support.seeded_log(3)
        support.write_bytes(path, support.read_bytes(path).replace(
            b"\n", b"\r\n"))
        self.assertTrue(ActionLog(path=path).verify().ok)
        log = ActionLog(path=path, clock=support.FixedClock(3))
        log.append("d", {})
        self.assertEqual(ActionLog(path=path).verify().n_records, 4)


class PayloadTests(unittest.TestCase):
    def test_accepted_payloads_verify(self):
        payloads = (
            {"steps": {9: "x", 10: "y"}},
            {i: i for i in range(0, 201, 7)},
            {1.5: "a", 10.25: "b", 2.0: "c"},
            {True: 1},
            {None: 1},
            {"t": (1, (2, 3))},
            {"a": {"b": {"c": {3: [{"d": {20: 1, 100: 2}}]}}}},
            {"lone surrogate": chr(0xD800), "emoji": chr(0x1F600)},
        )
        path = support.new_log_path()
        in_file = ActionLog(path=path, clock=support.FixedClock())
        in_memory = ActionLog(clock=support.FixedClock())
        for payload in payloads:
            for log in (in_file, in_memory):
                log.append("a", payload)
        for v in (ActionLog(path=path).verify(), in_memory.verify()):
            self.assertTrue(v.ok, v.break_detail)
            self.assertEqual(v.n_records, len(payloads))

    def test_record_holds_what_a_reader_will_see(self):
        rec = ActionLog().append("a", {"steps": {9: "x", 10: (1, 2)}})
        self.assertEqual(rec.payload, {"steps": {"9": "x", "10": [1, 2]}})

    def test_later_changes_do_not_reach_the_log(self):
        log = ActionLog(clock=support.FixedClock())
        payload = {"n": 1, "deep": {"list": [1]}}
        rec = log.append("a", payload)
        payload["n"] = 2
        payload["deep"]["list"].append(2)
        rec.payload["n"] = 3
        next(log.records()).payload["deep"]["list"].append(4)
        self.assertTrue(log.verify().ok)
        self.assertEqual(next(log.records()).payload,
                         {"n": 1, "deep": {"list": [1]}})

    def test_ts_must_be_a_string(self):
        path = support.new_log_path()
        for ts in (float("nan"), 0, object(), b"2026"):
            with self.subTest(ts=ts):
                with self.assertRaises(LogError):
                    ActionLog(path=path).append("a", {}, ts=ts)
                with self.assertRaises(LogError):
                    ActionLog(path=path, clock=lambda: ts).append("a", {})
        self.assertEqual(support.snapshot(path), (None, None))
        rec = ActionLog(path=path).append("a", {}, ts="2026-10-25")
        self.assertEqual(rec.ts, "2026-10-25")


if __name__ == "__main__":
    unittest.main()
