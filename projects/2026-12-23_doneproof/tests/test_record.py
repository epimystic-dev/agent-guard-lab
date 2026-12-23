"""The saved record: its form, resume(), verify(), and the rules DP-011 to DP-016."""

from __future__ import annotations

import codecs
import copy
import json
import os
import random
import re
import unittest

from tests import support
from tests.support import Box, FixedClock, good_events, line_of, read_record, renumber, write_record

import doneproof as dp


class RecordCase(support.TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.record = self.path("task.jsonl")
        self.set_port(80)

    def start(self, **more: object) -> dp.Run:
        more.setdefault("clock", FixedClock())
        run = dp.Run("set the port", self.record, base=self.dir, **more)
        run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)
        return run

    def finished(self) -> str:
        run = self.start()
        with run.attempt("write"):
            self.set_port(8080)
        run.done()
        return self.record

    def rules(self, check: dp.Check) -> list:
        return support.rules_of(check.scan.findings)


class FormTests(RecordCase):
    def test_a_run_writes_exactly_the_documented_record(self) -> None:
        run = self.start()
        with run.attempt("deploy(8080)") as attempt:
            attempt.said("OK: port set to 8080")
        with self.assertRaises(dp.NotDone):
            run.done()
        with run.attempt("write config.json", because="deploy() writes another file") as attempt:
            self.set_port(8080)
            attempt.said("OK")
        run.done()
        expected = good_events(self.dir)
        self.assertEqual(read_record(self.record), expected)
        with open(self.record, "rb") as f:
            self.assertEqual(f.read(), b"".join(line_of(e) for e in expected))
        self.assertEqual(run.events, tuple(expected))

    def test_same_input_same_bytes(self) -> None:
        written = []
        for name in ("a.jsonl", "b.jsonl"):
            self.set_port(80)
            self.record = self.path(name)
            self.finished()
            with open(self.record, "rb") as f:
                written.append(f.read())
        self.assertEqual(written[0], written[1])

    def test_long_values_are_stored_as_a_digest(self) -> None:
        for length, stored in ((1998, "value"), (1999, "long")):      # two characters are the quotes
            with self.subTest(length):
                run = dp.Run("t", base=self.dir)
                run.stays("a", Box("x" * length))
                first = run.events[-1]["first"]
                self.assertEqual(list(first), [stored])
                if stored == "long":
                    self.assertEqual(first["long"]["characters"], 2001)
                    self.assertRegex(first["long"]["sha256"], r"\A[0-9a-f]{64}\Z")
                self.assertEqual(run.done().state, "done")

    def test_long_values_are_compared_after_a_resume(self) -> None:
        box = Box("x" * 5000)
        run = dp.Run("t", self.record, base=self.dir)
        run.stays("a", box)
        box.value = "x" * 4999 + "y"
        again = dp.resume(self.record, {"a": box})
        with self.assertRaises(dp.NotDone) as caught:
            again.done()
        self.assertEqual(list(caught.exception.rules), ["DP-009"])
        box.value = "x" * 5000
        self.assertEqual(again.done().state, "done")

    def test_the_record_is_ascii(self) -> None:
        run = self.start()
        run.stays("caf" + chr(0xE9), Box(chr(0x202E)))
        with open(self.record, "rb") as f:
            data = f.read()
        self.assertTrue(data.isascii())
        self.assertEqual(json.loads(data.splitlines()[-1])["name"], "caf" + chr(0xE9))

    def test_the_attempt_is_written_before_it_acts(self) -> None:
        run = self.start()
        with run.attempt("deploy"):
            self.assertEqual(read_record(self.record)[-1]["event"], "attempt")

    def test_the_default_clock_writes_utc_time(self) -> None:
        run = dp.Run("t", base=self.dir)
        self.assertRegex(run.events[0]["at"], r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


class WritingTests(RecordCase):
    def test_an_existing_file_is_never_taken_over(self) -> None:
        self.write("task.jsonl", "something else\n")
        with self.assertRaises(dp.RecordError):
            self.start()
        self.assertEqual(self.read("task.jsonl"), b"something else\n")
        with self.assertRaises(dp.RecordError):
            dp.Run("t", self.path("missing", "task.jsonl"), base=self.dir)

    def test_a_record_that_cannot_be_written_stops_the_run(self) -> None:
        run = self.start()
        with open(self.record, "ab") as f:
            f.write(b"somebody else\n")
        with self.assertRaises(dp.RecordError):
            with run.attempt("deploy"):
                self.fail("it acted although the attempt could not be written down")
        self.set_port(8080)
        for call in (run.done, run.look, lambda: run.stop("x"), lambda: run.attempt("y").__enter__()):
            with self.assertRaises(dp.RunError):
                call()

    def test_done_that_cannot_be_written_is_not_done(self) -> None:
        run = self.start()
        self.set_port(8080)
        os.remove(self.record)
        with self.assertRaises(dp.DoneproofError):
            run.done()
        with self.assertRaises(dp.DoneproofError):
            run.done()

    def test_the_record_may_not_be_watched(self) -> None:
        self.write("watched/a.txt", "1")
        for record, reader in ((self.path("watched", "task.jsonl"), dp.folder_sha256("watched")),
                               (self.path("own.jsonl"), dp.file_sha256("own.jsonl")),
                               (self.path("whole.jsonl"), dp.folder_sha256("."))):
            with self.subTest(os.path.basename(record)):
                run = dp.Run("t", record, base=self.dir)
                with self.assertRaises(ValueError):
                    run.stays("watched", reader)
        run = dp.Run("t", self.path("watched-not.jsonl"), base=self.dir)      # near miss: a similar name next to it
        run.stays("watched", dp.folder_sha256("watched"))
        self.assertEqual(run.done().state, "done")

    def test_a_link_does_not_hide_that_the_record_is_watched(self) -> None:
        self.write("real/a.txt", "1")
        self.folder_link("real", "alias")
        for record, watched in (("alias/one.jsonl", "real"), ("real/two.jsonl", "alias")):
            with self.subTest(record):
                run = dp.Run("t", self.path(*record.split("/")), base=self.dir)
                with self.assertRaises(ValueError):
                    run.changes("watched", dp.folder_sha256(watched))


    def test_a_run_that_never_began_leaves_no_file(self) -> None:
        def broken() -> str:
            raise OSError("no clock")

        for name, more in (("clock fails", {"clock": broken}), ("clock gives no text", {"clock": lambda: 5}),
                           ("base is bytes", {"base": os.fsencode(self.dir)}),
                           ("nobody takes the event", {"on_event": lambda event: 1 / 0})):
            with self.subTest(name):
                with self.assertRaises(Exception):
                    dp.Run("t", self.record, **dict({"base": self.dir}, **more))
                self.assertFalse(os.path.exists(self.record))
        self.start()                             # so the name is free for the next try


class ResumeTests(RecordCase):
    def test_the_first_reading_is_kept(self) -> None:
        self.start()
        self.set_port(8080)
        run = dp.resume(self.record, clock=FixedClock())
        self.assertEqual(run.state, "open")
        report = run.done()
        self.assertEqual([(s.before.value, s.now.value, s.outcome) for s in report.statuses], [(80, 8080, "confirmed")])
        self.assertEqual(dp.verify(self.record).scan.verdict, dp.Verdict.HEALTHY)

    def test_what_was_tried_is_remembered(self) -> None:
        run = self.start()
        with run.attempt("deploy"):
            pass
        run = dp.resume(self.record)
        with self.assertRaises(dp.AttemptRefused) as caught:
            with run.attempt("deploy"):
                self.fail("the same try was started again")
        self.assertEqual(list(caught.exception.rules), ["DP-005"])

    def test_a_refused_expectation_is_remembered(self) -> None:
        run = self.start()
        with self.assertRaises(dp.ExpectationRefused):
            run.stays("tests", dp.folder_sha256("tests"))
        self.set_port(8080)
        run = dp.resume(self.record)
        with self.assertRaises(dp.NotDone):
            run.done()
        self.write("tests/a.py", "1")
        run.stays("tests", dp.folder_sha256("tests"))
        self.assertEqual(run.done().state, "done")

    def test_a_crash_inside_an_attempt(self) -> None:
        code = ("import os, doneproof as dp\n"
                "run = dp.Run('t', 'task.jsonl')\n"
                "run.becomes('port', dp.json_value('config.json', '/server/port'), 8080)\n"
                "with run.attempt('deploy'):\n"
                "    os._exit(7)\n")
        self.assertEqual(support.python("-c", code, cwd=self.dir).code, 7)
        check = dp.verify(self.record)
        self.assertEqual((check.record, self.rules(check)), ("consistent", ["DP-013"]))
        self.assertIn("attempt 1", check.scan.findings[0].message)
        self.assertEqual(check.scan.verdict, dp.Verdict.NEEDS_ATTENTION)

        run = dp.resume(self.record)
        self.assertEqual((run.state, run.events[-1]["event"], run.events[-1]["ended"]), ("open", "after", "interrupted"))
        with self.assertRaises(dp.AttemptRefused) as caught:
            with run.attempt("deploy", "after the crash"):
                self.fail("a try in doubt was repeated blindly")
        self.assertEqual(list(caught.exception.rules), ["DP-006"])
        self.set_port(8080)
        self.assertEqual(run.done().state, "done")
        self.assertEqual(self.rules(dp.verify(self.record)), [])

    def test_own_readers_must_be_given_again(self) -> None:
        box = Box(1)
        run = self.start()
        run.becomes("ticket", box, 2)
        with self.assertRaises(dp.RunError):
            dp.resume(self.record)
        for readers in ({"tickets": box}, {"ticket": box, "port": box}, {"ticket": box, "x": box}):
            with self.assertRaises(ValueError):
                dp.resume(self.record, readers)
        run = dp.resume(self.record, {"ticket": box})
        self.set_port(8080)
        box.value = 2
        self.assertEqual(run.done().state, "done")

    def test_a_closed_run_stays_closed(self) -> None:
        self.finished()
        before = self.read("task.jsonl")
        with self.assertRaises(dp.RunError):
            dp.resume(self.record)
        self.assertEqual(self.read("task.jsonl"), before)

    def test_the_base_folder_must_be_there(self) -> None:
        events = good_events(self.path("moved-away"))[:2]
        write_record(self.record, events)
        with self.assertRaises(dp.RunError):
            dp.resume(self.record)


class VerifyTests(RecordCase):
    def test_a_good_record(self) -> None:
        check = dp.verify(self.finished())
        self.assertIsInstance(check, dp.Check)
        self.assertEqual((check.record, check.outside, check.state, check.task), ("consistent", "matches", "done", "set the port"))
        self.assertIsInstance(check.scan, dp.ScanResult)
        self.assertEqual((self.rules(check), check.scan.verdict), ([], dp.Verdict.HEALTHY))
        self.assertEqual([(s.name, s.met) for s in check.statuses], [("port", True)])

    def test_verify_changes_nothing(self) -> None:
        self.finished()
        before = self.read("task.jsonl")
        dp.verify(self.record)
        self.assertEqual(self.read("task.jsonl"), before)

    def test_the_outside_moved_on(self) -> None:
        self.finished()
        self.set_port(80)
        check = dp.verify(self.record)
        self.assertEqual((check.record, check.outside, self.rules(check)), ("consistent", "differs", ["DP-009"]))
        self.assertEqual(check.scan.verdict, dp.Verdict.UNHEALTHY)
        self.write("config.json", "{")
        check = dp.verify(self.record)
        self.assertEqual((check.record, check.outside, self.rules(check)), ("consistent", "not fully read", ["DP-010"]))
        self.assertEqual(check.scan.verdict, dp.Verdict.UNHEALTHY)

    def test_leaving_the_outside_alone(self) -> None:
        self.finished()
        self.set_port(80)
        check = dp.verify(self.record, outside=False)
        self.assertEqual((check.record, check.outside, self.rules(check)), ("consistent", "not checked", []))

    def test_the_folder_was_moved(self) -> None:
        old, new = self.path("old"), self.path("new")
        os.mkdir(old)
        self.set_port(80, "old/config.json")
        self.write("old/a.txt", "x")
        run = dp.Run("t", self.record, base=old)
        run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)
        run.becomes("gone", dp.path_kind("a.txt"), dp.ABSENT)
        self.set_port(8080, "old/config.json")
        os.remove(self.path("old", "a.txt"))
        run.done()
        os.rename(old, new)
        self.assertNotEqual(dp.verify(self.record).scan.verdict, dp.Verdict.HEALTHY)
        check = dp.verify(self.record, base=new)
        self.assertEqual((check.outside, check.scan.verdict), ("matches", dp.Verdict.HEALTHY))

    def test_a_missing_base_folder_does_not_confirm_that_something_is_gone(self) -> None:
        os.mkdir(self.path("old"))
        self.write("old/a.txt", "x")
        run = dp.Run("t", self.record, base=self.path("old"))
        run.becomes("gone", dp.path_kind("a.txt"), dp.ABSENT)
        os.remove(self.path("old", "a.txt"))
        run.done()
        os.rename(self.path("old"), self.path("new"))
        check = dp.verify(self.record)
        self.assertNotEqual(check.outside, "matches")
        self.assertNotEqual(check.scan.verdict, dp.Verdict.HEALTHY)

    def test_dp013_still_open(self) -> None:
        self.start()
        check = dp.verify(self.record)
        self.assertEqual((check.state, self.rules(check)), ("open", ["DP-013"]))
        self.assertEqual(check.scan.findings[0].severity, dp.Severity.MEDIUM)
        self.assertEqual(check.scan.verdict, dp.Verdict.NEEDS_ATTENTION)

    def test_dp014_stopped(self) -> None:
        self.start().stop("port is taken")
        check = dp.verify(self.record)
        self.assertEqual((check.state, self.rules(check)), ("stopped", ["DP-014"]))
        self.assertIn("port is taken", check.scan.findings[0].message)
        self.assertEqual(check.scan.verdict, dp.Verdict.NEEDS_ATTENTION)

    def test_dp015_no_change_shown(self) -> None:
        run = dp.Run("t", self.record, base=self.dir)
        run.holds("port", dp.json_value("config.json", "/server/port"), 80)
        run.stays("file", dp.file_sha256("config.json"))
        run.done()
        check = dp.verify(self.record)
        self.assertEqual((check.outside, self.rules(check)), ("matches", ["DP-015"]))
        self.assertEqual(check.scan.verdict, dp.Verdict.NEEDS_ATTENTION)

    def test_dp016_not_read_here(self) -> None:
        box = Box(1)
        run = dp.Run("t", self.record, base=self.dir)
        run.becomes("ticket", box, 2)
        box.value = 2
        run.done()
        calls = box.calls
        check = dp.verify(self.record)
        self.assertEqual((check.outside, self.rules(check)), ("not fully read", ["DP-016"]))
        self.assertEqual(check.scan.verdict, dp.Verdict.NEEDS_ATTENTION)
        self.assertIn("ticket", check.scan.findings[0].message)
        self.assertEqual(box.calls, calls)
        check = dp.verify(self.record, readers={"ticket": box})
        self.assertEqual((check.outside, self.rules(check)), ("matches", []))
        self.assertEqual(box.calls, calls + 1)
        box.value = 1
        check = dp.verify(self.record, readers={"ticket": box})
        self.assertEqual((check.outside, self.rules(check)), ("differs", ["DP-009"]))

    def test_no_date_changes_the_answer(self) -> None:
        self.set_port(8080)
        for at in ("1970-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "yesterday", ""):
            events = good_events(self.dir)
            for event in events:
                event["at"] = at
            write_record(self.record, events)
            check = dp.verify(self.record)
            self.assertEqual((check.record, check.outside, self.rules(check)), ("consistent", "matches", []), at)


class UnreadableTests(RecordCase):
    """DP-011: a damaged record is never healthy, and never a crash."""

    def unreadable(self, name: str, data: object, rules: tuple = ("DP-011",)) -> None:
        with self.subTest(name):
            if data is not None:
                self.write("task.jsonl", data)
            check = dp.verify(self.record)
            self.assertEqual(len(check.scan.findings), 1)
            self.assertIn(self.rules(check)[0], rules)
            if rules == ("DP-011",):
                self.assertEqual((check.record, check.scan.verdict), ("unreadable", dp.Verdict.UNKNOWN))
            self.assertNotEqual(check.outside, "matches")
            self.assertTrue(check.scan.findings[0].message.isascii())
            with self.assertRaises(dp.RecordError) as caught:
                dp.resume(self.record)
            self.assertIn(list(caught.exception.rules)[0], rules)

    def test_dp011_unreadable(self) -> None:
        events = good_events(self.dir)
        good = b"".join(line_of(e) for e in events)
        opened = line_of(events[0])
        self.unreadable("missing", None)
        self.unreadable("empty", b"")
        self.unreadable("only a mark", codecs.BOM_UTF8)
        self.unreadable("only a line end", b"\n")
        self.unreadable("not text", b"\x80\x81\xfe\n")
        self.unreadable("words", "hello\n")
        self.unreadable("a list", "[]\n")
        self.unreadable("null", "null\n")
        self.unreadable("no open line", b"".join(line_of(e) for e in events[1:]))
        self.unreadable("last line cut off", good[:-20])
        self.unreadable("no line end at the end", good[:-1])
        self.unreadable("key twice", opened.replace(b'"n":1', b'"n":1,"n":1'))
        self.unreadable("key twice later", good.replace(b'"number":2', b'"number":2,"number":2', 1))
        self.unreadable("NaN", good.replace(b'{"value":80}', b'{"value":NaN}', 1))
        self.unreadable("Infinity", good.replace(b'{"value":80}', b'{"value":Infinity}', 1))
        self.unreadable("very deep", opened + b'{"a":' + b"[" * 100000 + b"]" * 100000 + b"}\n")
        self.unreadable("utf-16 without mark", good.decode("ascii").encode("utf-16-le"))
        self.unreadable("two on one line", good.replace(b"\n", b" ", 1))
        self.unreadable("later line is a list", opened + b"[]\n", ("DP-011", "DP-012"))
        self.unreadable("another format", good.replace(b'"format":1', b'"format":2'), ("DP-011", "DP-012"))

    def test_a_folder_is_not_a_record(self) -> None:
        check = dp.verify(self.dir)
        self.assertEqual((check.record, self.rules(check)), ("unreadable", ["DP-011"]))

    def test_a_record_over_the_limit_is_refused(self) -> None:
        opened = line_of(good_events(self.dir)[0])
        padded = opened[:-2] + b" " * (50 * 1024 * 1024) + opened[-2:]      # still valid JSON
        self.unreadable("too long", padded)
        self.assertIn("larger than", dp.verify(self.record).scan.findings[0].message)

    def test_marks_and_crlf_are_read(self) -> None:
        self.set_port(8080)
        good = b"".join(line_of(e) for e in good_events(self.dir))
        for name, data in (("crlf", good.replace(b"\n", b"\r\n")), ("mark", codecs.BOM_UTF8 + good)):
            with self.subTest(name):
                self.write("task.jsonl", data)
                check = dp.verify(self.record)
                self.assertEqual((check.record, check.outside, self.rules(check)), ("consistent", "matches", []))


class ContradictionTests(RecordCase):
    """DP-012: a record is accepted only if a run could have written it."""

    def setUp(self) -> None:
        super().setUp()
        self.set_port(8080)
        self.events = good_events(self.dir)

    def check_events(self, events: list) -> dp.Check:
        write_record(self.record, events)
        return dp.verify(self.record)

    def contradicts(self, name: str, line: int, events: list) -> None:
        with self.subTest(name):
            check = self.check_events(events)
            self.assertEqual((check.record, self.rules(check)), ("contradicts itself", ["DP-012"]))
            self.assertEqual(check.scan.verdict, dp.Verdict.UNHEALTHY)
            self.assertNotEqual(check.outside, "matches")
            self.assertTrue(check.scan.findings[0].where.endswith(":%d" % line), check.scan.findings[0])
            with self.assertRaises(dp.RecordError) as caught:
                dp.resume(self.record)
            self.assertEqual(list(caught.exception.rules), ["DP-012"])

    def edited(self, line: int, **changes: object) -> list:
        """The good record with members of one line replaced; ... takes a member away."""
        events = copy.deepcopy(self.events)
        for key, value in changes.items():
            if value is ...:
                del events[line - 1][key]
            else:
                events[line - 1][key] = value
        return events

    def joined(self, *parts: list) -> list:
        """Copies of these lines, numbered anew."""
        return renumber([copy.deepcopy(event) for part in parts for event in part])

    def refusal(self, rule: str) -> dict:
        return {"event": "refused", "what": "deploy(8080)", "because": None, "rule": rule,
                "readings": {"port": {"value": 80}}}

    def test_the_good_record_is_accepted(self) -> None:
        check = self.check_events(self.events)
        self.assertEqual((check.record, check.outside, self.rules(check)), ("consistent", "matches", []))

    def test_dp012_contradictions(self) -> None:
        strange = {"type": "web_page", "path": "config.json", "pointer": "/server/port"}
        port = lambda value: {"port": {"value": value}}
        for name, line, events in (
            ("jump in the numbering", 4, self.edited(4, n=9)),
            ("number as a float", 2, self.edited(2, n=2.0)),
            ("unknown event", 5, self.edited(5, event="nearly-done")),
            ("extra member", 3, self.edited(3, note="x")),
            ("missing member", 3, self.edited(3, because=...)),
            ("time is not text", 3, self.edited(3, at=5)),
            ("wrong outcome", 4, self.edited(4, outcomes={"port": "confirmed"})),
            ("unknown outcome", 4, self.edited(4, outcomes={"port": "fine"})),
            ("done with a wrong reading", 8, self.edited(8, readings=port(80))),
            ("done against its own readings", 8, self.edited(8, readings=port(80), outcomes={"port": "lost"})),
            ("done with an unread reading", 8, self.edited(8, readings={"port": {"unread": "away"}}, outcomes={"port": "unread"})),
            ("done without readings", 8, self.edited(8, readings={}, outcomes={})),
            ("reading of something unknown", 8, self.edited(8, readings={"port": {"value": 8080}, "x": {"value": 1}})),
            ("already so at the start", 2, self.edited(2, first={"value": 8080})),
            ("unread at the start", 2, self.edited(2, first={"unread": "away"})),
            ("wanted value unread", 2, self.edited(2, want={"unread": "away"})),
            ("no wanted value", 2, self.edited(2, want=None)),
            ("unknown kind", 2, self.edited(2, kind="improves")),
            ("unknown reader", 2, self.edited(2, reader=strange)),
            ("a reading its reader cannot return", 4, self.edited(4, readings={"port": {"absent": "folder"}},
                                                                 outcomes={"port": "different"})),
            ("a reading of two kinds", 4, self.edited(4, readings={"port": {"value": 80, "absent": "file"}})),
            ("the same try again", 6, self.edited(6, what="deploy(8080)", because=None)),
            ("started from a moved outside", 6, self.edited(6, readings=port(81))),
            ("started without a reading", 6, self.edited(6, readings={"port": {"unread": "away"}})),
            ("end of another attempt", 4, self.edited(4, number=7)),
            ("attempt number", 6, self.edited(6, number=3)),
            ("unknown ending", 4, self.edited(4, ended="finished")),
            ("interrupted but read", 4, self.edited(4, ended="interrupted")),
            ("safe is not true or false", 3, self.edited(3, repeat_is_safe=1)),
            ("a line after the end", 9, self.joined(self.events, self.events[4:5])),
            ("done twice", 9, self.joined(self.events, self.events[7:])),
            ("opened twice", 2, self.joined(self.events[:1], self.events)),
            ("the same name twice", 3, self.joined(self.events[:2], self.events[1:])),
            ("an attempt without its end", 4, self.joined(self.events[:3], self.events[4:])),
            ("done without an expectation", 2, self.joined(
                self.events[:1], [{"event": "done", "readings": {}, "outcomes": {}}])),
            ("done refused although everything was so", 8, self.joined(
                self.events[:7], [{"event": "not-done", "readings": port(8080), "outcomes": {"port": "confirmed"}}])),
            ("an attempt refused without a ground", 3, self.joined(self.events[:2], [self.refusal("DP-005")])),
            ("an attempt refused for another rule", 5, self.joined(self.events[:4], [self.refusal("DP-006")])),
        ):
            self.contradicts(name, line, events)

    def test_dp012_blind_repetition(self) -> None:
        events = self.edited(4, ended="raised", said="TimeoutError: no answer")
        events[5].update(what="deploy(8080)", because="again")
        self.contradicts("a try in doubt was repeated", 6, events)
        events[5]["repeat_is_safe"] = True
        self.assertEqual(self.check_events(events).record, "consistent")

    def test_dp012_done_over_a_refused_expectation(self) -> None:
        refused = {"event": "not-expected", "name": "tests", "kind": "stays", "rule": "DP-001", "why": "nothing there"}
        events = self.joined(self.events[:2], [refused], self.events[2:])
        self.contradicts("a refused expectation was left open", 9, events)

    def test_dp012_a_folder_reading_without_a_digest(self) -> None:
        self.write("tests/a.py", "1")
        run = dp.Run("t", self.path("record.jsonl"), base=self.dir)
        run.stays("tests", dp.folder_sha256("tests"))
        run.stays("file", dp.file_sha256("config.json"))
        run.stays("count", dp.text_count("config.json", "port"))
        events = read_record(self.path("record.jsonl"))
        for line, wrong in ((2, 5), (2, "x"), (3, "x"), (3, 5), (4, "1"), (4, -1), (4, True)):
            changed = copy.deepcopy(events)
            changed[line - 1]["first"] = {"value": wrong}
            self.contradicts("%d %r" % (line, wrong), line, changed)

    def test_the_answer_does_not_depend_on_the_machine(self) -> None:
        def renamed(base: str, old: str, new: str) -> list:
            file, gone = {"value": "file"}, {"absent": "path"}
            reader = lambda path: {"type": "path_kind", "path": path}
            return renumber([
                {"event": "open", "format": 1, "task": "rename", "base": base, "repeats": 1},
                {"event": "expect", "name": "new", "kind": "becomes", "reader": reader(new), "want": file, "first": gone},
                {"event": "expect", "name": "old", "kind": "becomes", "reader": reader(old), "want": gone, "first": file},
                {"event": "done", "readings": {"new": file, "old": gone}, "outcomes": {"new": "confirmed", "old": "confirmed"}}])

        write_record(self.record, renamed("/repo", "readme.md", "README.md"))
        self.assertEqual(dp.verify(self.record, outside=False).record, "consistent")
        write_record(self.record, renamed("/repo", "a/b", "a\\b"))              # there a backslash is part of a name
        self.assertEqual(dp.verify(self.record, outside=False).record, "consistent")
        for base, old, new in (("C:\\repo", "readme.md", "README.md"), ("C:\\repo", "a/b", "c:\\repo\\a\\b"),
                               ("/repo", "a", "/repo/b/../a")):
            self.contradicts("%s %s %s" % (base, old, new), 3, renamed(base, old, new))

    def test_many_expectations_and_attempts_end_in_an_answer(self) -> None:
        reader = {"type": "file_sha256", "path": "f"}
        expected = [{"event": "expect", "name": "e%d" % i, "kind": "changes", "reader": reader, "want": None,
                     "first": {"absent": "file"}} for i in range(1001)]
        write_record(self.record, renumber(self.events[:1] + expected[:1000]))
        self.assertEqual(self.rules(dp.verify(self.record)), ["DP-013"])
        self.contradicts("expectations", 1002, renumber(self.events[:1] + expected))
        tries = []
        for number in range(1, 2002):
            tries += [dict(self.events[2], number=number, what=str(number)), dict(self.events[3], number=number)]
        write_record(self.record, renumber([dict(e) for e in self.events[:2] + tries[:-2]]))
        self.assertEqual(self.rules(dp.verify(self.record)), ["DP-013"])
        self.contradicts("attempts", 4003, renumber([dict(e) for e in self.events[:2] + tries]))

    def test_near_misses_are_consistent(self) -> None:
        for name, events in (
            ("other words", self.edited(6, because="another reason")),
            ("no reason but another action", self.edited(6, because=None)),
            ("nothing said", self.edited(4, said=None)),
            ("the same try was refused", self.joined(self.events[:4], [self.refusal("DP-005")], self.events[4:])),
            ("two tries were allowed", self.edited(6, what="deploy(8080)", because=None)),
        ):
            with self.subTest(name):
                if name == "two tries were allowed":
                    events[0]["repeats"] = 2
                self.assertEqual(self.check_events(events).record, "consistent")

    def test_a_damaged_record_never_crashes(self) -> None:
        chance = random.Random(7)
        good = b"".join(line_of(e) for e in self.events)
        values = [None, True, 0, -1, 1.5, "", "x", [], {}, [[]], {"value": 1}, {"unread": 1}, {"long": {}}, "\ud800", 10 ** 30]
        for number in range(120):
            events = copy.deepcopy(self.events)
            data = good
            kind = number % 5
            if kind == 0:                                    # one byte is another one
                at = chance.randrange(len(good))
                data = good[:at] + bytes([chance.randrange(256)]) + good[at + 1:]
            elif kind == 1:                                  # a piece is missing
                at = chance.randrange(len(good))
                data = good[:at] + good[at + chance.randrange(1, 60):]
            elif kind == 2:                                  # lines in another order
                chance.shuffle(events)
                data = b"".join(line_of(e) for e in events)
            else:                                            # a member, perhaps a deep one, gets another value
                place = chance.choice(events)
                while True:
                    key = chance.choice(sorted(place))
                    if isinstance(place[key], dict) and place[key] and chance.random() < 0.7:
                        place = place[key]
                        continue
                    place[key] = chance.choice(values)
                    break
                data = b"".join(line_of(e) for e in events)
            self.write("task.jsonl", data)
            for outside in (True, False):
                check = dp.verify(self.record, outside=outside)          # must not raise
                if check.scan.verdict == dp.Verdict.HEALTHY:
                    lines = [json.loads(line) for line in data.splitlines()]
                    self.assertEqual(lines[-1]["event"], "done", data)
                    self.assertEqual(lines[-1]["readings"][lines[1]["name"]], lines[1]["want"], data)
                else:
                    self.assertTrue(check.scan.findings)
            before = self.read("task.jsonl")
            try:
                dp.resume(self.record)
            except (dp.DoneproofError, ValueError):
                self.assertEqual(self.read("task.jsonl"), before)

    def test_verify_twice_gives_the_same(self) -> None:
        texts = []
        for _ in range(2):
            check = self.check_events(self.edited(4, outcomes={"port": "confirmed"}))
            texts.append([(f.rule_id, f.severity, f.message, f.where, f.hint) for f in check.scan.findings])
        self.assertEqual(texts[0], texts[1])


class SeverityTests(unittest.TestCase):
    def test_severity_of_every_rule(self) -> None:
        for rule in dp.ALL_RULES:
            number = int(re.match(r"DP-([0-9]{3})\Z", rule.id).group(1))
            self.assertEqual(rule.severity, dp.Severity.HIGH if number <= 12 else dp.Severity.MEDIUM, rule.id)


if __name__ == "__main__":
    unittest.main()
