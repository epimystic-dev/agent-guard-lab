"""One record file, several sessions."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import threading
import unittest
from unittest import mock

from tests import support

from budgetgov import Governor, Verdict, load_record, verify_record
from budgetgov._lock import FileLock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _write(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        for line in lines:
            f.write((line if isinstance(line, str) else json.dumps(line))
                    + "\n")


def _line(seq, kind, session=None, payload=None):
    obj = {"seq": seq, "ts": 1.0, "kind": kind, "payload": payload or {}}
    if session is not None:
        obj["session"] = session
    return obj


def _ids(result):
    return [f.rule_id for f in result.findings]


class SeveralSessions(unittest.TestCase):
    def _healthy(self, path, sessions, lines):
        self.assertEqual(verify_record(path).findings, ())
        entries = support.strict_lines(path)
        self.assertEqual(len(entries), lines)
        self.assertEqual(len({e["session"] for e in entries}), sessions)

    def test_one_after_the_other(self):
        for count in (2, 5):
            with self.subTest(count=count):
                path = support.temp_record_path()
                gov = Governor(record_path=path)
                for _ in range(count):
                    with gov.session() as s:
                        s.before_call()
                        s.after_call()
                self._healthy(path, count, 3 * count)

    def test_four_threads(self):
        path = support.temp_record_path()
        gov = Governor(record_path=path)
        errors = []

        def run():
            try:
                with gov.session() as s:
                    for _ in range(100):
                        s.before_call()
                        s.after_call()
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self._healthy(path, 4, 4 * 102)

    def test_three_processes(self):
        path = support.temp_record_path()
        code = (
            "import sys; from budgetgov import Governor\n"
            "with Governor(record_path=sys.argv[1]).session() as s:\n"
            "    for _ in range(100):\n"
            "        s.before_call(); s.after_call()\n"
        )
        env = dict(os.environ, PYTHONPATH=ROOT)
        procs = [
            subprocess.Popen([sys.executable, "-c", code, path], env=env)
            for _ in range(3)
        ]
        self.assertEqual([p.wait(timeout=60) for p in procs], [0, 0, 0])
        self._healthy(path, 3, 3 * 102)

    def test_path_object(self):
        path = pathlib.Path(support.temp_record_path())
        with Governor(record_path=path).session():
            pass
        self._healthy(path, 1, 2)

    def test_load_record_gives_the_session(self):
        path = support.temp_record_path()
        with Governor(record_path=path).session():
            pass
        ids = [e.session for e in load_record(path)]
        self.assertRegex(ids[0], "^[0-9a-f]{32}$")
        self.assertEqual(ids[0], ids[1])


class ChangedWorkingDirectory(unittest.TestCase):
    """A relative record_path means the folder in which the session was
    opened, for the record and for its lock."""

    def setUp(self):
        self.addCleanup(os.chdir, os.getcwd())
        self.start = os.path.dirname(support.temp_record_path())
        self.other = os.path.dirname(support.temp_record_path())

    def test_lock_stays_next_to_the_record(self):
        sub = os.path.join("logs", "budget.jsonl")
        for name in ("budget.jsonl", sub, pathlib.Path(sub), os.fsencode(sub)):
            with self.subTest(name=name):
                os.chdir(self.start)
                with Governor(record_path=name).session() as s:
                    os.chdir(self.other)
                    s.before_call()
                    s.after_call()
                path = os.path.join(self.start, os.fsdecode(name))
                self.assertEqual(verify_record(path).findings, ())
                self.assertTrue(os.path.exists(path + ".lock"))
                self.assertEqual(os.listdir(self.other), [])

    def test_two_sessions_use_the_same_lock(self):
        os.chdir(self.start)
        gov = Governor(record_path="budget.jsonl")
        with gov.session() as s:
            os.chdir(self.other)
            path = os.path.join(self.start, "budget.jsonl")
            with mock.patch("budgetgov.record._LOCK_TIMEOUT", 0.05):
                with FileLock(path, 1.0):
                    with self.assertRaises(TimeoutError):
                        s.before_call()
            s.before_call()
            s.after_call()
        self.assertEqual(verify_record(path).findings, ())


class RulesPerSession(unittest.TestCase):
    def setUp(self):
        self.path = support.temp_record_path()

    def _verify(self, *lines):
        _write(self.path, lines)
        return verify_record(self.path)

    def test_interleaved_sessions_are_healthy(self):
        r = self._verify(
            _line(1, "opened", "a"), _line(1, "opened", "b"),
            _line(2, "closed", "b"), _line(2, "closed", "a"),
        )
        self.assertEqual(r.findings, ())

    def test_gap_inside_one_session(self):
        r = self._verify(
            _line(1, "opened", "a"), _line(1, "opened", "b"),
            _line(3, "closed", "b"), _line(2, "closed", "a"),
        )
        self.assertEqual(_ids(r), ["BGR-003"])
        self.assertTrue(
            r.findings[0].message.startswith("session 2 of 2"),
            r.findings[0].message,
        )
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_session_without_opened(self):
        # 0.1.0 looked at the file as a whole and saw one 'opened'.
        r = self._verify(
            _line(1, "opened", "a"), _line(2, "closed", "a"),
            _line(1, "reservation", "b"),
        )
        self.assertEqual(_ids(r), ["BGR-005"])
        self.assertTrue(r.findings[0].message.startswith("session 2 of 2"))

    def test_session_never_closed(self):
        r = self._verify(
            _line(1, "opened", "a"),
            _line(1, "opened", "b"), _line(2, "closed", "b"),
        )
        self.assertEqual(_ids(r), ["BGR-006"])
        self.assertTrue(r.findings[0].message.startswith("session 1 of 2"))


class OldFormat(unittest.TestCase):
    """Lines written by 0.1.x have no session field."""

    def setUp(self):
        self.path = support.temp_record_path()

    def test_two_sessions_are_healthy(self):
        two = [
            _line(1, "opened"), _line(2, "reservation"), _line(3, "closed"),
        ] * 2
        _write(self.path, two)
        self.assertEqual(verify_record(self.path).findings, ())
        self.assertEqual(load_record(self.path)[0].session, "")

    def test_gap_in_the_second_session(self):
        _write(self.path, [
            _line(1, "opened"), _line(2, "closed"),
            _line(1, "opened"), _line(3, "closed"),
        ])
        r = verify_record(self.path)
        self.assertEqual(_ids(r), ["BGR-003"])
        self.assertTrue(r.findings[0].message.startswith("session 2 of 2"))

    def test_new_session_appended_to_an_old_file(self):
        _write(self.path, [_line(1, "opened"), _line(2, "closed")])
        with Governor(record_path=self.path).session():
            pass
        self.assertEqual(verify_record(self.path).findings, ())


class NonJsonNumbers(unittest.TestCase):
    """BGR-007."""

    def setUp(self):
        self.path = support.temp_record_path()

    def test_fires_on_each_token(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                _write(self.path, [
                    _line(1, "opened"),
                    '{"seq": 2, "ts": 1.0, "kind": "closed", "payload": '
                    '{"used": {"spend": ' + token + '}}}',
                ])
                r = verify_record(self.path)
                self.assertEqual(_ids(r), ["BGR-007"])
                self.assertIn("line 2 contains " + token + ",",
                              r.findings[0].message)
                self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_once_for_a_file_with_many(self):
        _write(self.path, [
            '{"seq": 1, "ts": NaN, "kind": "opened", "payload": {"a": NaN}}',
            '{"seq": 2, "ts": NaN, "kind": "closed", "payload": {}}',
        ])
        r = verify_record(self.path)
        self.assertEqual(_ids(r), ["BGR-007"])
        self.assertIn("lines affected: 2", r.findings[0].message)

    def test_does_not_fire_on_the_word_in_a_string(self):
        _write(self.path, [
            _line(1, "opened", payload={"label": "NaN Infinity"}),
            _line(2, "closed", payload={"used": {"spend": None}}),
        ])
        self.assertEqual(verify_record(self.path).findings, ())


class MalformedLines(unittest.TestCase):
    def test_load_record_names_the_line(self):
        head = '{"seq": 2, "kind": "closed", "payload": {}, '
        for bad in (
            "5", "null", "[]", '"x"', '["seq", "ts", "kind", "payload"]',
            head + '"ts": null}', head + '"ts": "1.0"}',
            head + '"ts": true}', head + '"ts": 1' + "0" * 400 + "}",
            head + '"ts": 1.0, "session": 5}',
            "[" * 100000,
        ):
            with self.subTest(bad=bad[:60]):
                path = support.temp_record_path()
                _write(path, [_line(1, "opened"), bad])
                with self.assertRaisesRegex(ValueError, "record line 2 "):
                    load_record(path)
                r = verify_record(path)
                self.assertEqual(_ids(r), ["BGR-001"])


if __name__ == "__main__":
    unittest.main()
