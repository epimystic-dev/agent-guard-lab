"""A live run: the four expectations, attempts, done() and stop(), and the rules DP-001 to DP-010."""

from __future__ import annotations

import json
import os
import shutil
import threading
import unittest

from tests import support
from tests.support import Box, FixedClock, Script

import doneproof as dp


class RunCase(support.TempCase):
    def run_(self, task: str = "a task", record: object = None, **more: object) -> dp.Run:
        more.setdefault("base", self.dir)
        more.setdefault("clock", FixedClock())
        more.setdefault("sleep", self.no_sleep)
        return dp.Run(task, record, **more)

    def no_sleep(self, seconds: float) -> None:
        self.fail("nothing here should wait")

    def port_run(self, **more: object) -> dp.Run:
        """A run that expects config.json to change its port from 80 to 8080."""
        self.set_port(80)
        run = self.run_(**more)
        run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)
        return run

    def refused(self, rule: str, call, *args: object, **kwargs: object) -> dp.ExpectationRefused:
        with self.assertRaises(dp.ExpectationRefused) as caught:
            call(*args, **kwargs)
        self.assertIn(rule, caught.exception.rules)
        return caught.exception

    def not_done(self, run: dp.Run, *rules: str) -> dp.NotDone:
        """done() is refused with exactly these rules, one finding per problem, and the run stays open."""
        with self.assertRaises(dp.NotDone) as caught:
            run.done()
        if rules:
            self.assertEqual(sorted(support.rules_of(caught.exception.findings)), sorted(rules))
        self.assertEqual(run.state, "open")
        return caught.exception

    def not_started(self, rule: str, run: dp.Run, what: str, because: object = None, **more: object) -> dp.AttemptRefused:
        """The attempt is refused with this rule, and its block does not run."""
        with self.assertRaises(dp.AttemptRefused) as caught:
            with run.attempt(what, because, **more):
                self.fail("the block ran although the attempt had to be refused")
        self.assertEqual(list(caught.exception.rules), [rule])
        self.assertEqual(run.state, "open")
        return caught.exception

    def outcomes(self, holder: object) -> dict:
        return {s.name: s.outcome for s in holder.statuses}


class DoneTests(RunCase):
    def test_done_only_when_the_file_says_so(self) -> None:
        run = self.port_run(task="set the port")
        with run.attempt("deploy(8080)") as attempt:
            self.set_port(8080, "config.local.json")
            attempt.said("OK: port set to 8080")
        self.assertEqual(self.outcomes(attempt), {"port": "unchanged"})
        self.assertEqual((attempt.number, attempt.ended, attempt.all_met), (1, "returned", False))
        self.assertEqual(list(attempt.confirmed), [])
        refusal = self.not_done(run, "DP-007")
        self.assertIn("still 80, expected 8080", str(refusal))
        self.assertIn("NOT DONE: set the port", str(refusal))
        self.assertEqual(self.outcomes(refusal), {"port": "unchanged"})

        with run.attempt("write config.json", "deploy() writes another file") as attempt:
            self.set_port(8080)
        self.assertEqual(self.outcomes(attempt), {"port": "confirmed"})
        self.assertEqual((attempt.number, attempt.all_met, list(attempt.confirmed)), (2, True, ["port"]))
        self.assertEqual(run.state, "open")

        report = run.done()
        self.assertIsInstance(report, dp.Report)
        self.assertEqual((report.state, report.task, run.state), ("done", "set the port", "done"))
        self.assertEqual(self.outcomes(report), {"port": "confirmed"})
        self.assertEqual(list(report.confirmed), ["port"])
        self.assertFalse(report.unfinished)
        self.assertIn("2 attempts recorded", report.text())
        self.assertEqual(str(report), report.text())
        self.assertTrue(report.text().startswith("DONE: set the port"), report.text())
        self.assertIn("80 -> 8080", report.text())
        self.assertIn(report.at, report.text())
        json.dumps(report.to_json(), allow_nan=False)

    def test_the_actions_own_message_never_counts(self) -> None:
        for said in ("OK: port is 8080", {"port": 8080}, 8080, True, None, "x" * 5000):
            with self.subTest(said=repr(said)[:20]):
                run = self.port_run()
                with run.attempt("deploy") as attempt:
                    attempt.said(said)
                self.assertEqual(self.outcomes(attempt), {"port": "unchanged"})
                self.not_done(run, "DP-007")
        # and a report of failure does not count against a change that is there
        run = self.port_run()
        with run.attempt("deploy") as attempt:
            self.set_port(8080)
            attempt.said("ERROR: nothing was written")
        self.assertEqual(run.done().state, "done")

    def test_a_cut_is_announced(self) -> None:
        run = self.port_run()
        with run.attempt("one") as attempt:
            attempt.said("x" * 1000)
        self.assertEqual(run.events[-1]["said"], "x" * 1000)
        with run.attempt("two") as attempt:
            attempt.said("y" * 5000)
        said = run.events[-1]["said"]
        self.assertTrue(said.startswith("y" * 900))
        self.assertNotIn("y" * 1001, said)
        self.assertRegex(said, r"5,?000")

    def test_done_takes_a_fresh_reading(self) -> None:
        box = Box("open")
        run = self.run_()
        run.becomes("ticket", box, "closed")
        with run.attempt("close it") as attempt:
            box.value = "closed"
        self.assertTrue(attempt.all_met)
        box.value = "open"                       # undone between the attempt and done()
        self.not_done(run, "DP-009")
        box.value = "closed"
        calls = box.calls
        self.assertEqual(run.done().state, "done")
        self.assertGreater(box.calls, calls)

    def test_partly_is_not_done_and_stop_says_what_is(self) -> None:
        one, two = Box(1), Box(1)
        run = self.run_()
        run.becomes("one", one, 2)
        run.becomes("two", two, 2)
        with run.attempt("both"):
            one.value = 2
        refusal = self.not_done(run, "DP-007")
        self.assertEqual(self.outcomes(refusal), {"one": "confirmed", "two": "unchanged"})
        report = run.stop("two is locked")
        self.assertEqual((report.state, report.why, run.state), ("stopped", "two is locked", "stopped"))
        self.assertEqual(self.outcomes(report), {"one": "confirmed", "two": "unchanged"})
        self.assertIn("two is locked", report.text())
        self.assertFalse(report.text().startswith("DONE"), report.text())

    def test_one_finding_for_every_problem(self) -> None:
        boxes = [Box(1) for _ in range(4)]
        run = self.run_()
        for number, box in enumerate(boxes[:3]):
            run.becomes("b%d" % number, box, 2)
        run.stays("kept", boxes[3])
        boxes[1].value, boxes[3].value = 3, 9
        boxes[2].error = OSError("no route")
        refusal = self.not_done(run, "DP-007", "DP-008", "DP-010", "DP-009")
        self.assertEqual(set(refusal.rules), {"DP-007", "DP-008", "DP-009", "DP-010"})
        for finding in refusal.findings:
            self.assertIsInstance(finding, dp.Finding)
            self.assertEqual(finding.severity, dp.Severity.HIGH)
            self.assertTrue(finding.message and finding.hint)

    def test_nothing_expected_is_never_done(self) -> None:
        run = self.run_()
        with self.assertRaises(dp.RunError):
            run.done()
        self.assertNotEqual(run.state, "done")

    def test_everything_must_be_so_in_one_and_the_same_reading(self) -> None:
        # a is right only in the first look at done(), b only from the second look on: never both together
        a, b = Script(1, 1, 2, 1), Script(1, 1, 1, 2)
        run = self.run_(rereads=3, sleep=lambda seconds: None)
        run.becomes("a", a, 2)
        run.becomes("b", b, 2)
        self.not_done(run)

    def test_a_reader_that_ends_the_program_does_not_end_the_task(self) -> None:
        for error in (KeyboardInterrupt(), SystemExit(0)):
            with self.subTest(type(error).__name__):
                box = Box(1)
                run = self.run_()
                run.becomes("a", box, 2)
                box.value, box.error = 2, error
                with self.assertRaises(BaseException):
                    run.done()
                self.assertNotEqual(run.state, "done")


class RereadTests(RunCase):
    def test_rereads_wait_for_a_late_change(self) -> None:
        box, waits = Box("old"), []

        def sleep(seconds: float) -> None:
            waits.append(seconds)
            if len(waits) == 2:
                box.value = "new"

        run = self.run_(rereads=5, pause=0.25, sleep=sleep)
        run.becomes("value", box, "new")
        with run.attempt("send") as attempt:
            pass
        self.assertEqual(self.outcomes(attempt), {"value": "confirmed"})
        self.assertEqual(waits, [0.25, 0.25])
        self.assertEqual(run.done().state, "done")
        self.assertEqual(waits, [0.25, 0.25], "nothing to wait for once everything is as expected")

    def test_rereads_end(self) -> None:
        waits: list = []
        run = self.run_(rereads=3, pause=2, sleep=waits.append)
        run.becomes("value", Box("old"), "new")
        self.not_done(run, "DP-007")
        self.assertEqual(waits, [2, 2, 2])


class ExpectationTests(RunCase):
    """DP-001, DP-002, DP-003 and DP-010 when an expectation is written."""

    def test_dp001_already_so(self) -> None:
        self.set_port(8080)
        run = self.run_()
        reader = dp.json_value("config.json", "/server/port")
        error = self.refused("DP-001", run.becomes, "port", reader, 8080)
        self.assertIn("8080", str(error))
        with self.assertRaises(dp.DoneproofError):      # the caller swallowed the refusal: still not done
            run.done()
        run.holds("port", reader, 8080)
        self.assertEqual(self.outcomes(run.done()), {"port": "kept"})

    def test_dp001_near_miss_other_type(self) -> None:
        self.set_port("8080")
        run = self.run_()
        run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)
        self.not_done(run, "DP-007")

    def test_dp001_absent_already(self) -> None:
        run = self.run_()
        self.refused("DP-001", run.becomes, "gone", dp.path_kind("old.cfg"), dp.ABSENT)

    def test_dp001_nothing_to_keep(self) -> None:
        self.write("a.json", "{}")
        run = self.run_()
        for name, reader in (("folder", dp.folder_sha256("tests")), ("file", dp.file_sha256("missing")),
                             ("field", dp.json_value("a.json", "/x")), ("own", lambda: dp.ABSENT)):
            with self.subTest(name):
                self.refused("DP-001", run.stays, name, reader)

    def test_dp001_says_what_helps(self) -> None:
        self.set_port(8080)
        run = self.run_()
        already = str(self.refused("DP-001", run.becomes, "port", dp.json_value("config.json", "/server/port"), 8080))
        self.assertIn("--already-ok", already)
        nothing = str(self.refused("DP-001", run.stays, "tests", dp.folder_sha256("testz")))
        self.assertNotIn("--already-ok", nothing)
        self.assertIn("Check the path", nothing)

    def test_dp001_a_path_may_stay_absent(self) -> None:
        run = self.run_()
        run.stays("no lock file", dp.path_kind("lock"))
        self.assertEqual([s.outcome for s in run.look()], ["kept"])
        self.write("lock", "x")
        self.not_done(run, "DP-009")

    def test_a_swallowed_refusal_is_remembered(self) -> None:
        good, weak = Box(1), Box(5)
        run = self.run_()
        run.becomes("good", good, 2)
        self.refused("DP-001", run.becomes, "weak", weak, 5)
        good.value = 2
        refusal = self.not_done(run)
        self.assertIn("weak", str(refusal))
        with self.assertRaises(dp.DoneproofError):      # another name does not settle it
            run.holds("other", weak, 5)
            run.done()
        run.holds("weak", weak, 5)
        self.assertEqual(run.done().state, "done")

    def test_dp002_contradictions(self) -> None:
        self.set_port(80)
        full = self.path("config.json")
        pairs = {
            "two values": (("becomes", 8080), ("becomes", 9090)),
            "becomes and holds": (("becomes", 8080), ("holds", 9090)),
            "stays and becomes": (("stays",), ("becomes", 8080)),
            "stays and changes": (("stays",), ("changes",)),
            "stays and holds another": (("stays",), ("holds", 8080)),
            "changes and holds the present": (("changes",), ("holds", 80)),
        }
        for name, pair in pairs.items():
            for order in (pair, pair[::-1]):
                for path in ("config.json", full):          # the same place, written in two ways
                    with self.subTest(name, first=order[0][0], path=path == full):
                        run = self.run_()
                        (kind, *rest), (other, *others) = order
                        getattr(run, kind)("one", dp.json_value("config.json", "/server/port"), *rest)
                        self.refused("DP-002", getattr(run, other), "two", dp.json_value(path, "/server/port"), *others)
                        with self.assertRaises(dp.NotDone):
                            run.done()

    def test_dp002_not_a_contradiction(self) -> None:
        self.write("config.json", '{"port": 80, "host": "a"}')
        port, host = dp.json_value("config.json", "/port"), dp.json_value("config.json", "/host")
        run = self.run_()
        run.becomes("port", port, 8080)
        run.becomes("port again", port, 8080)
        run.changes("port moves", port)
        run.holds("port holds", port, 8080)
        run.stays("host", host)
        run.holds("host holds", host, "a")
        run.becomes("own", Box(1), 2)
        run.becomes("another own", Box(1), 3)            # readers of the caller's own are never compared
        self.write("config.json", '{"port": 8080, "host": "a"}')
        self.assertEqual({s.name for s in run.look() if s.met},
                         {"port", "port again", "port moves", "port holds", "host", "host holds"})

    def test_dp003_unsteady(self) -> None:
        # a value that moves by itself must not pass for a result, whichever way it is expected
        for kind, more in (("changes", ()), ("stays", ()), ("becomes", (2,)), ("holds", (2,))):
            with self.subTest(kind):
                run = self.run_()
                self.refused("DP-003", getattr(run, kind), "counter", Script(*range(100)), *more)
                with self.assertRaises(dp.NotDone):
                    run.done()
                steady = Box(1)
                getattr(self.run_(), kind)("steady", steady, *more)
                self.assertEqual(steady.calls, 2)

    def test_dp010_an_expectation_needs_a_first_reading(self) -> None:
        self.write("a.json", "{broken")
        for kind, more in (("becomes", (1,)), ("holds", (1,)), ("changes", ()), ("stays", ())):
            with self.subTest(kind):
                run = self.run_()
                self.refused("DP-010", getattr(run, kind), "a", dp.json_value("a.json", "/x"), *more)
                with self.assertRaises(dp.DoneproofError):
                    run.done()

    def test_unusable_arguments(self) -> None:
        run = self.run_()
        run.becomes("taken", Box(1), 2)
        self.write("a.txt", "a")
        for name, call in (
            ("name used", lambda: run.stays("taken", Box(1))), ("empty name", lambda: run.stays("", Box(1))),
            ("NaN", lambda: run.becomes("a", Box(1), float("nan"))), ("a set", lambda: run.becomes("a", Box(1), {1})),
            ("None from an own reader", lambda: run.becomes("a", Box(1), None)),
            ("unknown kind of path", lambda: run.becomes("a", dp.path_kind("a.txt"), "File")),
            ("no digest", lambda: run.becomes("a", dp.file_sha256("a.txt"), "abc")),
            ("count as text", lambda: run.becomes("a", dp.text_count("a.txt", "a"), "0")),
            ("count below 0", lambda: run.becomes("a", dp.text_count("a.txt", "a"), -1)),
            ("count True", lambda: run.becomes("a", dp.text_count("a.txt", "b"), True)),
        ):
            with self.subTest(name):
                with self.assertRaises((ValueError, TypeError)):
                    call()
        for reader in ("config.json", None, 80):
            with self.assertRaises(TypeError):
                run.becomes("b", reader, 2)

    def test_changes(self) -> None:
        self.write("a.txt", "one")
        for name, data, outcome in (("other", "two", "confirmed"), ("same", "one", "unchanged"), ("emptied", "", "different"),
                                    ("gone", None, "different")):
            with self.subTest(name):
                self.write("a.txt", "one")
                run = self.run_()
                run.changes("a", dp.file_sha256("a.txt"))
                with run.attempt("edit") as attempt:
                    if data is None:
                        os.remove(self.path("a.txt"))
                    else:
                        self.write("a.txt", data)
                self.assertEqual(self.outcomes(attempt), {"a": outcome})
                if outcome == "confirmed":
                    self.assertEqual(run.done().state, "done")
                else:
                    self.not_done(run, "DP-007" if outcome == "unchanged" else "DP-008")

    def test_changes_from_nothing(self) -> None:
        run = self.run_()
        run.changes("a", dp.file_sha256("new.txt"))
        self.not_done(run, "DP-007")
        self.write("new.txt", "")
        self.not_done(run, "DP-008")
        self.write("new.txt", "x")
        self.assertEqual(run.done().state, "done")

    def test_an_emptied_file_is_not_a_changed_one(self) -> None:
        self.write("a.txt", "one")
        run = self.run_()
        run.changes("a", dp.path_kind("a.txt"))
        self.write("a.txt", "")
        self.not_done(run, "DP-008")
        run = self.run_()
        run.becomes("a", dp.path_kind("b.txt"), "empty file")      # asked for by name, it is a result
        self.write("b.txt", "")
        self.assertEqual(run.done().state, "done")

    def test_an_emptied_folder_is_not_a_changed_one(self) -> None:
        self.write("dist/a.js", "1")
        run = self.run_()
        run.changes("dist", dp.folder_sha256("dist"))
        os.remove(self.path("dist", "a.js"))
        self.not_done(run, "DP-008")
        os.mkdir(self.path("dist", "still-no-file"))
        self.not_done(run)
        shutil.rmtree(self.path("dist"))
        self.not_done(run)
        self.write("dist/a.js", "2")
        self.assertEqual(run.done().state, "done")

    def test_field_gone_needs_the_file(self) -> None:
        self.write("a.json", '{"debug": true, "x": 1}')
        run = self.run_()
        run.becomes("no debug", dp.json_value("a.json", "/debug"), dp.ABSENT)
        os.remove(self.path("a.json"))
        self.not_done(run, "DP-008")
        self.write("a.json", '{"x": 1}')
        self.assertEqual(run.done().state, "done")

    def test_file_gone(self) -> None:
        self.write("old.cfg", "x")
        run = self.run_()
        run.becomes("gone", dp.path_kind("old.cfg"), dp.ABSENT)
        self.not_done(run, "DP-007")
        self.write("old.cfg", "")
        self.not_done(run, "DP-008")
        os.remove(self.path("old.cfg"))
        self.assertEqual(run.done().state, "done")


class OutcomeTests(RunCase):
    """DP-007 to DP-010: what a later reading can turn out to be."""

    def test_dp008_different(self) -> None:
        run = self.port_run()
        with run.attempt("deploy") as attempt:
            self.set_port("8080")
        self.assertEqual(self.outcomes(attempt), {"port": "different"})
        self.assertIn('80 -> "8080", expected 8080', attempt.statuses[0].line())
        self.not_done(run, "DP-008")
        self.write("config.json", '{"server": {"port": 8080.0}}')
        self.assertEqual(run.done().state, "done")

    def test_dp009_a_later_step_undoes_an_earlier_one(self) -> None:
        run = self.port_run()
        with run.attempt("one"):
            self.set_port(8080)
        with run.attempt("two") as attempt:
            self.set_port(80)
        self.assertEqual(self.outcomes(attempt), {"port": "lost"})
        self.assertFalse(attempt.all_met)
        self.not_done(run)

    def test_dp009_lost_without_an_attempt(self) -> None:
        run = self.port_run()
        self.set_port(8080)
        self.assertEqual([s.outcome for s in run.look()], ["confirmed"])
        self.set_port(81)
        for _ in range(3):                      # it stays lost, however often it is read
            self.not_done(run, "DP-009")
        self.assertEqual([s.outcome for s in run.look()], ["lost"])
        self.set_port(8080)
        self.assertEqual(self.outcomes(run.done()), {"port": "confirmed"})

    def test_dp009_does_not_name_a_culprit(self) -> None:
        self.write("tests/a.py", "1")
        run = self.run_()
        run.stays("tests", dp.folder_sha256("tests"))
        with run.attempt("the only step"):
            self.write("tests/b.py", "1")
        self.assertNotRegex(str(self.not_done(run, "DP-009")), "somebody|later step")

    def test_text_and_number_are_told_apart_in_words(self) -> None:
        for now, want, words in (("2.0", 2.0, "expected 2 (not as text)"), (2, "2", 'expected "2" as text'),
                                 (3, 2, "expected 2 ["), ("3", "2", 'expected "2" ['), (dp.ABSENT, "2", 'expected "2" [')):
            with self.subTest(words):
                box = Box("old")
                run = self.run_()
                run.becomes("a", box, want)
                box.value = now
                self.assertIn(words, run.look()[0].line())

    def test_dp009_stays(self) -> None:
        self.write("tests/a.py", "1")
        run = self.run_()
        run.stays("tests", dp.folder_sha256("tests"))
        self.write("tests/a.py", "2")
        for _ in range(3):                      # it stays lost, however often it is read
            self.not_done(run, "DP-009")
        self.write("tests/a.py", "1")           # rewritten, but the same content
        self.assertEqual(self.outcomes(run.done()), {"tests": "kept"})

    def test_kept_does_not_hide_a_second_change(self) -> None:
        self.write("a.txt", "0")
        run = self.run_()
        run.changes("a", dp.file_sha256("a.txt"))
        reader = dp.file_sha256(self.path("a.txt"))
        with run.attempt("one"):
            self.write("a.txt", "1")
        first = support.look(reader).value
        with run.attempt("two") as attempt:
            self.write("a.txt", "2")
        second = support.look(reader).value
        self.assertEqual(self.outcomes(attempt), {"a": "kept"})
        line = attempt.statuses[0].line()
        self.assertIn(first[:12], line)
        self.assertIn(second[:12], line)
        self.assertEqual(list(attempt.confirmed), [])

    def test_dp010_unread_is_neither(self) -> None:
        run = self.port_run()
        with run.attempt("deploy") as attempt:
            self.write("config.json", '{"server": {"port": 8080}')
        self.assertEqual(self.outcomes(attempt), {"port": "unread"})
        self.assertFalse(attempt.all_met)
        self.assertFalse(attempt.statuses[0].met)
        self.not_done(run, "DP-010")
        self.set_port(8080)
        self.assertEqual(run.done().state, "done")

    def test_dp010_an_attempt_may_repair_what_is_known_to_be_unread(self) -> None:
        run = self.port_run()
        self.write("config.json", '{"server": {"port": 80},}')
        for _ in range(2):                       # news: the picture has to be accepted first
            self.not_started("DP-010", run, "repair it")
        self.assertEqual([s.outcome for s in run.look()], ["unread"])
        with run.attempt("wrong repair") as attempt:
            pass
        self.assertEqual((self.outcomes(attempt), list(attempt.confirmed)), ({"port": "unread"}, []))
        self.not_started("DP-005", run, "wrong repair")
        self.not_done(run, "DP-010")
        with run.attempt("repair it") as attempt:
            self.set_port(80)
        self.assertEqual((self.outcomes(attempt), list(attempt.confirmed)), ({"port": "different"}, []))
        self.write("config.json", "{")
        run.look()
        with run.attempt("repair and set it") as attempt:
            self.set_port(8080)
        self.assertEqual(self.outcomes(attempt), {"port": "confirmed"})
        self.assertIn("could not be read -> 8080", attempt.statuses[0].line())
        self.assertEqual(run.done().state, "done")

    def test_dp010_readable_again_is_compared_with_the_last_known_value(self) -> None:
        run = self.port_run()
        self.write("config.json", "{")
        run.look()
        self.set_port(81)
        self.not_started("DP-004", run, "deploy")
        self.set_port(80)
        with run.attempt("deploy"):
            pass

    def test_dp006_an_unread_place_does_not_hide_a_try_in_doubt(self) -> None:
        run = self.port_run()
        with self.assertRaises(TimeoutError):
            with run.attempt("deploy"):
                self.write("config.json", "{")
                raise TimeoutError("no answer")
        self.not_started("DP-006", run, "deploy", "again")

    def test_unread_is_not_kept(self) -> None:
        box = Box(1)
        run = self.run_()
        run.stays("a", box)
        box.error = OSError("away")
        self.not_done(run, "DP-010")
        box.error, box.value = None, None
        self.not_done(run, "DP-010")
        box.value = 1
        self.assertEqual(run.done().state, "done")

    def test_status_members(self) -> None:
        run = self.port_run()
        with run.attempt("deploy") as attempt:
            self.set_port(8080)
        status = attempt.statuses[0]
        self.assertIsInstance(status, dp.Status)
        self.assertEqual((status.name, status.kind, status.outcome, status.met), ("port", "becomes", "confirmed", True))
        self.assertEqual((status.want.value, status.before.value, status.now.value), (8080, 80, 8080))
        self.assertEqual(status.about, "field /server/port in config.json")
        self.assertEqual(status.line().strip(), "confirmed  port: 80 -> 8080 [field /server/port in config.json]")
        self.assertLessEqual({"name", "kind", "want", "before", "now", "outcome", "met"}, set(status.to_json()))


class OwnReaderTests(RunCase):
    def test_a_ready_made_reader_is_not_a_function(self) -> None:
        self.write("a.json", '{"a": 1}')
        reader = dp.json_value("a.json", "a")
        self.assertFalse(callable(reader))
        record = self.path("task.jsonl")
        self.run_(record=record).becomes("a", Box(1), 2)
        for call in (dp.resume, dp.verify):
            with self.assertRaises(TypeError):
                call(record, readers={"a": reader})

    def test_what_is_not_a_value_is_unread(self) -> None:
        for value in (None, float("nan"), float("inf"), {1, 2}, object(), b"bytes", {1: "a"}, [None, {"a": {3}}]):
            with self.subTest(repr(value)[:20]):
                self.refused("DP-010", self.run_().stays, "a", Box(value))
        deep: list = []
        for _ in range(5000):
            deep = [deep]
        self.refused("DP-010", self.run_().stays, "a", Box(deep))
        endless: list = []
        endless.append(endless)
        self.refused("DP-010", self.run_().stays, "a", Box(endless))

    def test_an_error_is_unread_and_named(self) -> None:
        box = Box(1)
        box.error = TimeoutError("no answer " + chr(0x202E))
        text = str(self.refused("DP-010", self.run_().becomes, "a", box, 2))
        self.assertIn("TimeoutError", text)
        self.assertIn("no answer <U+202E>", text)

    def test_values_are_compared_by_type(self) -> None:
        for first, now, want, met in ((0, 1, True, False), (0, True, 1, False), (0, "1", 1, False), (0, 1.0, 1, True),
                                      (0, (1, 2), [1, 2], True), (0, {"b": 1, "a": 2}, {"a": 2, "b": 1}, True),
                                      (0, dp.ABSENT, 1, False)):
            with self.subTest(now=repr(now), want=want):
                box = Box(first)
                run = self.run_()
                run.becomes("a", box, want)
                box.value = now
                self.assertIs(run.look()[0].met, met)

    def test_a_reading_is_a_copy(self) -> None:
        live = {"items": [1]}
        run = self.run_()
        run.changes("list", lambda: live)
        live["items"].append(2)
        self.assertEqual(self.outcomes(run.done()), {"list": "confirmed"})

        live = {"items": [1]}
        run = self.run_()
        run.stays("list", lambda: live)
        live["items"].append(2)
        self.not_done(run, "DP-009")

    def test_the_wanted_value_is_a_copy(self) -> None:
        want = {"state": "new"}
        run = self.run_()
        run.becomes("a", Box({"state": "old"}), want)
        want["state"] = "old"                    # must not turn the present state into the wanted one
        self.not_done(run, "DP-007")

    def test_an_object_that_equals_everything_proves_nothing(self) -> None:
        class Agreeable:
            def __eq__(self, other: object) -> bool:
                return True

            __hash__ = None

        class AgreeableText(str):
            def __eq__(self, other: object) -> bool:
                return True

            __hash__ = str.__hash__

        for value, rule in ((Agreeable(), "DP-010"), (AgreeableText("old"), "DP-007")):
            box = Box("old")
            run = self.run_()
            run.becomes("a", box, "new")
            box.value = value
            self.not_done(run, rule)

    def test_absent_is_a_value_of_its_own(self) -> None:
        box = Box(1)
        run = self.run_()
        run.becomes("a", box, dp.ABSENT)
        box.value = None
        self.not_done(run, "DP-010")
        box.value = dp.ABSENT
        self.assertEqual(run.done().state, "done")


class AttemptTests(RunCase):
    """DP-004, DP-005 and DP-006, and what an attempt does when it goes wrong."""

    def nothing(self, run: dp.Run, what: str, because: object = None, **more: object) -> dp.Attempt:
        with run.attempt(what, because, **more) as attempt:
            pass
        return attempt

    def test_dp004_moved_since_last_look(self) -> None:
        run = self.port_run()
        self.set_port(81)
        for _ in range(2):                       # being refused does not make the new picture an accepted one
            text = str(self.not_started("DP-004", run, "deploy"))
            self.assertIn("80", text)
            self.assertIn("81", text)
        self.assertEqual(run.events[-1]["event"], "refused")
        self.assertEqual(run.events[-1]["rule"], "DP-004")
        self.assertEqual([s.now.value for s in run.look()], [81])
        self.assertEqual(self.nothing(run, "deploy").number, 1)

    def test_dp004_near_misses(self) -> None:
        run = self.port_run()
        self.set_port(81)
        self.set_port(80)                        # moved and came back
        self.nothing(run, "one")
        self.set_port(81)
        self.not_done(run, "DP-008")             # a refused done() is a look as well
        self.nothing(run, "two")
        with run.attempt("three"):
            self.set_port(82)
        self.nothing(run, "four")                # the end of an attempt is a look as well

    def test_dp005_same_try(self) -> None:
        run = self.port_run()
        self.nothing(run, "deploy")
        self.assertIn("attempt 1", str(self.not_started("DP-005", run, "deploy")))
        self.nothing(run, "deploy other")        # other words
        self.nothing(run, "deploy", "the disk was full")
        self.not_started("DP-005", run, "deploy", "the disk was full")
        self.not_started("DP-005", run, "deploy")
        self.set_port(81)                        # another starting point
        run.look()
        self.assertEqual(self.nothing(run, "deploy").number, 4)

    def test_dp005_budget_and_progress(self) -> None:
        run = self.port_run(repeats=2)
        self.nothing(run, "deploy")
        self.nothing(run, "deploy")
        self.not_started("DP-005", run, "deploy")

        run = self.port_run()
        with run.attempt("deploy"):
            self.set_port(8080)
        self.set_port(80)                        # somebody undid it: the same call may run again
        run.look()
        with run.attempt("deploy") as attempt:
            self.set_port(8080)
        self.assertEqual(list(attempt.confirmed), ["port"])

    def test_an_empty_reason_is_no_reason(self) -> None:
        run = self.port_run()
        self.nothing(run, "deploy")
        for because in ("", "  "):
            with self.assertRaises((ValueError, dp.AttemptRefused)):
                with run.attempt("deploy", because):
                    self.fail("an empty reason was taken for a new one")

    def test_a_raised_action_is_still_read_back(self) -> None:
        run = self.port_run()
        with self.assertRaises(TimeoutError):
            with run.attempt("deploy") as attempt:
                self.set_port(8080)
                raise TimeoutError("no answer")
        self.assertEqual(attempt.ended, "raised")
        self.assertEqual(self.outcomes(attempt), {"port": "confirmed"})
        self.assertEqual(run.done().state, "done")

    def test_dp006_in_doubt(self) -> None:
        run = self.port_run()
        with self.assertRaises(TimeoutError):
            with run.attempt("deploy"):
                raise TimeoutError("no answer")
        text = str(self.not_started("DP-006", run, "deploy"))
        self.assertIn("TimeoutError", text)
        self.assertIn("no answer", text)
        self.not_started("DP-006", run, "deploy", "trying again")
        self.not_started("DP-005", run, "deploy", repeat_is_safe=True)   # harmless, but still nothing new
        self.nothing(run, "another way")
        self.nothing(run, "deploy", "the write has a key", repeat_is_safe=True)

    def test_dp006_near_miss_it_worked(self) -> None:
        run = self.port_run()
        with self.assertRaises(TimeoutError):
            with run.attempt("deploy"):
                self.set_port(8080)
                raise TimeoutError("no answer")
        self.set_port(80)
        run.look()
        self.nothing(run, "deploy")

    def test_interrupted_attempt_is_not_read(self) -> None:
        for error in (KeyboardInterrupt, SystemExit):
            with self.subTest(error.__name__):
                box = Box(1)
                run = self.run_()
                run.becomes("a", box, 2)
                with self.assertRaises(error):
                    with run.attempt("send") as attempt:
                        calls = box.calls
                        raise error()
                self.assertEqual(box.calls, calls)
                self.assertEqual((attempt.ended, run.state), ("interrupted", "open"))
                event = run.events[-1]
                self.assertEqual((event["event"], event["ended"], event["readings"], event["outcomes"]),
                                 ("after", "interrupted", None, None))
                self.not_started("DP-006", run, "send", "again")
                self.assertTrue(run.stop("cut off").unfinished)

    def test_an_attempt_is_judged_every_time_it_is_entered(self) -> None:
        for repeats in (1, 2):                   # also where the same try would be allowed once more
            run = self.port_run(repeats=repeats)
            attempt = self.nothing(run, "deploy")
            with self.assertRaises(dp.DoneproofError):
                with attempt:
                    self.fail("a finished attempt was started again")

    def test_arguments(self) -> None:
        run = self.port_run()
        for what in ("", None, 5):
            with self.assertRaises((ValueError, TypeError)):
                with run.attempt(what):
                    self.fail("an attempt without words was started")


class ThreadTests(RunCase):
    """One run is one sequence of steps: nothing may come between a final reading and the end built on it."""

    def test_nothing_comes_between_the_reading_and_done(self) -> None:
        outside = {"a": 0, "b": 0}
        reading, go_on, ends = threading.Event(), threading.Event(), []
        slow = [False]

        def b() -> int:
            if slow[0]:
                reading.set()
                self.assertTrue(go_on.wait(60))
            return outside["b"]

        run = self.run_()
        run.becomes("a", lambda: outside["a"], 1)
        run.becomes("b", b, 1)
        with run.attempt("set both"):
            outside.update(a=1, b=1)
        slow[0] = True
        thread = threading.Thread(target=lambda: ends.append(run.done()))
        thread.start()
        try:
            self.assertTrue(reading.wait(60))
            for call in (run.done, run.look, lambda: run.stop("x"), lambda: run.stays("c", Box(1)),
                         lambda: run.attempt("undo a").__enter__()):
                with self.assertRaises(dp.RunError):
                    call()
        finally:
            go_on.set()
            thread.join(60)
        self.assertEqual([report.state for report in ends], ["done"])
        self.assertEqual([e["event"] for e in run.events], ["open", "expect", "expect", "attempt", "after", "done"])

    def test_a_reader_cannot_use_the_run_it_belongs_to(self) -> None:
        box = Box(1)
        run = self.run_()
        run.becomes("a", lambda: box() if box.value == 1 else run.look() and 2, 2)
        box.value = 2
        self.not_done(run, "DP-010")

    def test_many_threads_leave_a_sound_record(self) -> None:
        box, record = Box(1), self.path("task.jsonl")
        run = self.run_(record=record, clock=lambda: "now")
        run.becomes("a", box, 2)
        odd = []

        def looks() -> None:
            for _ in range(20):
                try:
                    run.look()
                except dp.RunError as e:
                    if "busy" not in str(e):
                        odd.append(e)
                except Exception as e:  # noqa: BLE001 - reported below
                    odd.append(e)

        threads = [threading.Thread(target=looks) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(odd, [])
        box.value = 2
        self.assertEqual(run.done().state, "done")
        self.assertEqual(dp.verify(record, outside=False).record, "consistent")


class StateTests(RunCase):
    def test_after_the_end_everything_is_refused(self) -> None:
        for end in ("done", "stop"):
            with self.subTest(end):
                run = self.port_run()
                self.set_port(8080)
                run.done() if end == "done" else run.stop("enough")
                events = run.events
                for call in (run.done, run.look, lambda: run.stop("again"), lambda: run.stays("x", Box(1)),
                             lambda: run.becomes("y", Box(1), 2), lambda: run.attempt("z").__enter__()):
                    with self.assertRaises(dp.RunError):
                        call()
                self.assertEqual(run.events, events)

    def test_inside_an_attempt_everything_is_refused(self) -> None:
        run = self.port_run()
        with run.attempt("deploy") as attempt:
            self.assertEqual(run.state, "acting")
            self.set_port(8080)
            for call in (run.done, run.look, lambda: run.stop("x"), lambda: run.stays("x", Box(1)),
                         lambda: run.attempt("inner").__enter__()):
                with self.assertRaises(dp.RunError):
                    call()
        self.assertTrue(attempt.all_met)
        self.assertEqual(run.done().state, "done")

    def test_stop_needs_a_reason_and_never_fails_because_of_a_reading(self) -> None:
        box = Box(1)
        run = self.run_()
        run.becomes("a", box, 2)
        for why in ("", "  "):
            with self.assertRaises(ValueError):
                run.stop(why)
        self.assertEqual(run.state, "open")
        box.error = OSError("away")
        report = run.stop("no connection")
        self.assertEqual((report.state, self.outcomes(report)), ("stopped", {"a": "unread"}))

    def test_stop_after_success_is_still_not_done(self) -> None:
        run = self.port_run()
        self.set_port(8080)
        report = run.stop("the user changed their mind")
        self.assertEqual(report.state, "stopped")
        self.assertFalse(report.text().startswith("DONE"))

    def test_on_event_failure_stops_the_run(self) -> None:
        def broken(event: dict) -> None:
            if event["event"] in ("attempt", "done"):
                raise OSError("the log is full")

        run = self.port_run(on_event=broken)
        with self.assertRaises(OSError):
            with run.attempt("deploy"):
                self.fail("it acted although the attempt could not be reported")
        run2 = self.port_run(on_event=broken)
        self.set_port(8080)
        with self.assertRaises(OSError):
            run2.done()
        self.assertNotEqual(run2.state, "done", "an end that could not be reported is no end")
        for one in (run, run2):
            for call in (one.done, one.look, lambda: one.stop("x"), lambda: one.attempt("y").__enter__()):
                with self.assertRaises(dp.RunError):
                    call()

    def test_an_unreported_look_stops_the_run_as_well(self) -> None:
        def broken(event: dict) -> None:
            if event["event"] in ("look", "not-done"):
                raise OSError("the log is full")

        for name in ("look", "done"):
            with self.subTest(name):
                run = self.port_run(on_event=broken)
                with self.assertRaises(OSError):
                    getattr(run, name)()
                self.set_port(8080)
                for call in (run.done, run.look, lambda: run.stop("x"), lambda: run.attempt("y").__enter__()):
                    with self.assertRaises(dp.RunError):
                        call()

    def test_on_event_gets_every_event(self) -> None:
        seen: list = []
        run = self.port_run(on_event=seen.append)
        with run.attempt("deploy"):
            self.set_port(8080)
        run.done()
        self.assertEqual([e["event"] for e in seen], ["open", "expect", "attempt", "after", "done"])
        self.assertEqual(tuple(seen), run.events)

    def test_events_that_were_handed_out_cannot_change_the_task(self) -> None:
        def weaken(event: dict) -> None:
            if event["event"] == "expect":
                event["want"] = event["first"]
                event["kind"] = "holds"
            event.get("readings", {}).clear()

        for name, run in (("on_event", self.port_run(on_event=weaken)), ("events", self.port_run())):
            with self.subTest(name):
                if name == "events":
                    for event in run.events:
                        weaken(event)
                self.not_done(run, "DP-007")
                self.set_port(8080)
                self.assertEqual(run.done().state, "done")
                self.set_port(80)

    def test_run_arguments(self) -> None:
        for name, make in (
            ("empty task", lambda: dp.Run("", base=self.dir)), ("no task", lambda: dp.Run(None, base=self.dir)),
            ("missing base", lambda: dp.Run("t", base=self.path("missing"))),
            ("base is a file", lambda: dp.Run("t", base=self.write("file", "x"))),
            ("repeats 0", lambda: dp.Run("t", base=self.dir, repeats=0)),
            ("repeats -1", lambda: dp.Run("t", base=self.dir, repeats=-1)),
            ("repeats text", lambda: dp.Run("t", base=self.dir, repeats="2")),
            ("rereads -1", lambda: dp.Run("t", base=self.dir, rereads=-1)),
            ("pause -1", lambda: dp.Run("t", base=self.dir, pause=-1)),
            ("pause too long", lambda: dp.Run("t", base=self.dir, pause=1e300)),
            ("base as bytes", lambda: dp.Run("t", base=os.fsencode(self.dir))),
            ("pause NaN", lambda: dp.Run("t", base=self.dir, pause=float("nan"))),
        ):
            with self.subTest(name):
                with self.assertRaises((ValueError, TypeError)):
                    make()

    def test_changing_the_working_folder_does_not_matter(self) -> None:
        self.set_port(80, "one/config.json")
        self.set_port(80, "two/config.json")
        before = os.getcwd()
        self.addCleanup(os.chdir, before)
        os.chdir(self.path("one"))
        run = dp.Run("t", clock=FixedClock())
        run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)
        os.chdir(self.path("two"))
        try:
            self.set_port(8080, "two/config.json")
            self.not_done(run, "DP-007")
            self.set_port(8080, "one/config.json")
            self.assertEqual(run.done().state, "done")
        finally:
            os.chdir(before)


class TextTests(RunCase):
    def test_every_text_is_plain_ascii(self) -> None:
        odd = "caf" + chr(0xE9) + chr(0x202E) + chr(7) + "\n" + chr(0x1F600)
        box = Box("old")
        run = self.run_(task="task " + odd)
        run.becomes("name " + odd, box, odd)
        box.value = "other " + odd
        texts = [str(self.not_done(run, "DP-008"))]
        with self.assertRaises(RuntimeError):
            with run.attempt("do " + odd) as attempt:
                attempt.said(odd)
                raise RuntimeError(odd)
        texts += [s.line() for s in attempt.statuses]
        error = self.not_started("DP-006", run, "do " + odd)
        texts += [str(error)] + [f.message + f.hint + f.where for f in error.findings]
        texts.append(run.stop("why " + odd).text())
        for text in texts:
            self.assertRegex(text, r"\A[\n -~]*\Z")
        self.assertIn("<U+202E>", texts[0])
        self.assertIn("<U+00E9>", texts[-1])

    def test_a_line_break_in_a_name_cannot_fake_a_line(self) -> None:
        run = self.run_()
        run.becomes("a\nDONE: everything", Box(1), 2)
        self.assertNotIn("\nDONE", str(self.not_done(run)))


if __name__ == "__main__":
    unittest.main()
