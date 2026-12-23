"""The command line: every flag, the exit codes of all five commands, --json, and what happens on bad input."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest
from unittest import mock

from tests import support
from tests.support import good_events, read_record, write_record

NOTHING = "pass"


def action(code: str) -> list:
    """The words after -- that make this interpreter run some code."""
    return ["--", sys.executable, "-S", "-c", code]


def writes(name: str, text: str) -> str:
    return "open(%r, 'w', newline='').write(%r)" % (name, text)


class CliCase(support.TempCase):
    PORT = ("--json-becomes", "config.json", "server/port", "8080")

    def setUp(self) -> None:
        super().setUp()
        self.set_port(80)

    def expect_code(self, code: int, *args: str, **more: object) -> support.Result:
        result = self.cli(*args, **more)
        self.assertEqual(result.code, code, "%r\n%r" % (args, result))
        return result

    def usage_error(self, *args: str) -> support.Result:
        result = self.expect_code(2, *args)
        self.assertEqual(result.out, "", args)
        self.assertTrue(result.err.strip(), args)
        return result

    def files(self) -> list:
        return sorted(os.path.relpath(os.path.join(folder, name), self.dir).replace(os.sep, "/")
                      for folder, _, names in os.walk(self.dir) for name in names)

    def expect_port(self, record: str = "task.jsonl") -> None:
        self.expect_code(0, "expect", record, "--task", "set the port", *self.PORT)


class FlagTests(CliCase):
    """Every expectation flag: once with an action that brings it about, once with one that does not."""

    def flag(self, flag: list, good: str, *bad: str) -> None:
        with self.subTest(flag[0], good=True):
            self.fresh()
            result = self.expect_code(0, "run", *flag, *action(good))
            self.assertTrue(result.out.startswith("DONE: "), result.out)
        for code in bad:
            with self.subTest(flag[0], bad=code):
                self.fresh()
                result = self.expect_code(2, "run", *flag, *action(code))
                self.assertIn("NOT DONE: ", result.out)

    def fresh(self) -> None:
        self.write("old.txt", "one two one")
        self.write("data.json", '{"a": {"b": 1}}')
        self.write("src/a.py", "1")
        self.write("src/cache/x", "1")
        for name in ("new.txt", "src/b.py", "src/cache/y"):
            if os.path.exists(self.path(name)):
                os.remove(self.path(name))

    def test_file_appears(self) -> None:
        self.flag(["--file-appears", "new.txt"], writes("new.txt", "x"), NOTHING, writes("new.txt", ""), writes("new2.txt", "x"))
        self.expect_code(2, "run", "--file-appears", "folder", *action("import os; os.mkdir('folder')"))

    def test_what_is_there_already_cannot_appear(self) -> None:
        self.write("empty.txt", "")
        os.mkdir(self.path("folder"))
        for flag, name in (("--empty-file-appears", "old.txt"), ("--file-appears", "folder"), ("--file-appears", "empty.txt")):
            for more in ([], ["--already-ok"]):
                with self.subTest(flag, name=name, more=more):
                    self.fresh()
                    self.usage_error("run", *more, flag, name, *action(writes("marker", "x")))
                    self.usage_error("expect", "r", "--task", "t", *more, flag, name)
                    self.assertFalse({"marker", "r"} & set(self.files()))
        self.expect_code(0, "run", "--already-ok", "--file-appears", "old.txt", *action(NOTHING))

    def test_empty_file_appears(self) -> None:
        self.flag(["--empty-file-appears", "new.txt"], writes("new.txt", ""), NOTHING, writes("new.txt", "x"))

    def test_file_gone(self) -> None:
        self.flag(["--file-gone", "old.txt"], "import os; os.remove('old.txt')", NOTHING, writes("old.txt", ""))

    def test_file_changes(self) -> None:
        self.flag(["--file-changes", "old.txt"], writes("old.txt", "x"), NOTHING, writes("old.txt", "one two one"),
                  writes("old.txt", ""), "import os; os.remove('old.txt')")

    def test_file_stays(self) -> None:
        self.flag(["--file-stays", "old.txt"], writes("old.txt", "one two one"), writes("old.txt", "x"),
                  "import os; os.remove('old.txt')")

    def test_file_becomes(self) -> None:
        digest = hashlib.sha256(b"x").hexdigest()
        self.flag(["--file-becomes", "old.txt", digest], writes("old.txt", "x"), NOTHING, writes("old.txt", "y"))

    def test_json_becomes(self) -> None:
        self.flag(["--json-becomes", "data.json", "a/b", "2"], writes("data.json", '{"a": {"b": 2}}'), NOTHING,
                  writes("data.json", '{"a": {"b": "2"}}'), writes("data.json", '{"a": {"b": 2}'))
        self.flag(["--json-becomes", "data.json", "/a/b", "null"], writes("data.json", '{"a": {"b": null}}'),
                  writes("data.json", '{"a": {}}'))
        self.flag(["--json-becomes", "data.json", "a/b", "-5"], writes("data.json", '{"a": {"b": -5}}'))
        self.flag(["--json-becomes", "data.json", "a/b", '"x"'], writes("data.json", '{"a": {"b": "x"}}'))

    def test_json_becomes_text(self) -> None:
        self.flag(["--json-becomes-text", "data.json", "a/b", "2"], writes("data.json", '{"a": {"b": "2"}}'), NOTHING,
                  writes("data.json", '{"a": {"b": 2}}'))
        self.flag(["--json-becomes-text", "data.json", "a/b", "--x"], writes("data.json", '{"a": {"b": "--x"}}'))

    def test_text_count(self) -> None:
        self.flag(["--text-count", "old.txt", "one", "0"], writes("old.txt", "two"), NOTHING, writes("old.txt", "one"),
                  "import os; os.remove('old.txt')")
        self.flag(["--text-count", "old.txt", "--", "1"], writes("old.txt", "a -- b"), NOTHING)
        self.flag(["--text-count", "old.txt", "--json", "1"], writes("old.txt", "a --json b"), NOTHING)

    def test_folder_changes(self) -> None:
        self.flag(["--folder-changes", "src"], writes("src/b.py", ""), NOTHING, "import shutil; shutil.rmtree('src')")
        self.flag(["--folder-changes", "src", "--skip", "cache"], writes("src/a.py", "2"), writes("src/cache/y", "1"))
        self.expect_code(0, "run", "--folder-changes", "new", *action("import os; os.mkdir('new');" + writes("new/a", "1")))

    def test_folder_stays(self) -> None:
        self.flag(["--folder-stays", "src"], NOTHING, writes("src/b.py", ""), writes("src/cache/y", "1"))
        self.flag(["--folder-stays", "src", "--skip", "cache"], writes("src/cache/y", "1"), writes("src/b.py", ""))
        self.flag(["--folder-stays", "src", "--skip", "a.py", "--skip", "cache"], writes("src/a.py", "9"), writes("src/b.py", ""))

    def test_several_flags_must_all_hold(self) -> None:
        flags = ["--file-appears", "new.txt", "--json-becomes", "data.json", "a/b", "2", "--folder-stays", "src"]
        both = writes("new.txt", "x") + ";" + writes("data.json", '{"a": {"b": 2}}')
        self.flag(flags, both, writes("new.txt", "x"), both + ";" + writes("src/a.py", "2"))


class RunTests(CliCase):
    def test_a_success_message_is_not_enough(self) -> None:
        code = "print('OK: port set to 8080');" + writes("config.local.json", '{"server": {"port": 8080}}')
        result = self.expect_code(2, "run", *self.PORT, *action(code))
        self.assertIn("OK: port set to 8080", result.err)
        self.assertNotIn("OK: port set to 8080", result.out.splitlines())
        self.assertTrue(result.out.startswith("The command ended with exit code 0, but:\nNOT DONE: "), result.out)
        self.assertIn("unchanged  config.json server/port: still 80, expected 8080 [field /server/port in config.json]",
                      result.out)

    def test_a_confirmed_change(self) -> None:
        self.write("tests/a.py", "1")
        result = self.expect_code(0, "run", *self.PORT, "--folder-stays", "tests",
                                  *action(writes("config.json", '{"server": {"port": 8080}}')))
        self.assertIn("confirmed  config.json server/port: 80 -> 8080 [field /server/port in config.json]", result.out)
        self.assertRegex(result.out, r"(?m)^ *kept +folder tests")
        self.assertIn("2 of 2 as expected", result.out)
        self.assertNotIn("attempt", result.out)
        self.assertEqual(self.files(), ["config.json", "tests/a.py"], "run left something behind")

    def test_a_failure_report_is_never_ignored(self) -> None:
        good = writes("config.json", '{"server": {"port": 8080}}')
        for ending in ("import sys; sys.exit(3)", "import os; os.kill(os.getpid(), 9)"):
            with self.subTest(ending):
                self.set_port(80)
                result = self.expect_code(1, "run", *self.PORT, *action(good + ";" + ending))
                self.assertNotRegex(result.out, r"(?m)^\W*DONE")
                self.assertTrue(result.out.startswith("AS EXPECTED, BUT THE COMMAND FAILED (exit code "), result.out)
        self.set_port(80)
        self.expect_code(2, "run", *self.PORT, *action("import sys; sys.exit(3)"))

    def test_a_refused_expectation_stops_the_command(self) -> None:
        self.set_port(8080)
        marker = action(writes("marker", "x"))
        self.expect_code(2, "run", *self.PORT, *marker)
        self.expect_code(2, "run", "--folder-stays", "no-such-folder", *marker)
        self.expect_code(2, "run", "--file-appears", "x", "--file-stays", "config.json", "--file-changes", "config.json", *marker)
        self.assertEqual(self.files(), ["config.json"])

    def test_already_ok(self) -> None:
        self.set_port(8080)
        self.expect_code(0, "run", "--already-ok", *self.PORT, *action(NOTHING))
        self.expect_code(0, "run", *self.PORT, "--already-ok", *action(NOTHING))
        self.expect_code(0, "run", "--already-ok", "--file-gone", "missing", *action(NOTHING))
        self.expect_code(2, "run", "--already-ok", *self.PORT, *action(writes("config.json", "{}")))
        self.expect_code(2, "run", "--already-ok", "--file-appears", "missing", *action(NOTHING))
        self.expect_code(2, "run", "--already-ok", *self.PORT, "--folder-stays", "missing", *action(NOTHING))

    def test_already_ok_where_it_has_no_effect(self) -> None:
        for flag in ("--file-changes", "--file-stays"):
            self.usage_error("run", "--already-ok", flag, "config.json", *action(writes("marker", "x")))
        self.assertEqual(self.files(), ["config.json"])
        result = self.expect_code(2, "run", "--already-ok", *self.PORT, "--file-changes", "config.json", *action(NOTHING))
        self.assertIn("writing the same again is none", result.out)

    def test_a_command_that_cannot_be_started(self) -> None:
        self.expect_code(2, "run", *self.PORT, "--", "no-such-command-anywhere")
        self.expect_code(2, "run", "--file-stays", "config.json", "--", "no-such-command-anywhere")

    def test_run_needs_an_expectation_and_a_command(self) -> None:
        marker = writes("marker", "x")
        self.usage_error("run", *action(marker))
        self.usage_error("run", "--already-ok", *action(marker))
        self.usage_error("run", *self.PORT)
        self.usage_error("run", *self.PORT, "--")
        self.assertEqual(self.files(), ["config.json"])

    def test_the_words_of_the_command_are_left_alone(self) -> None:
        code = "import sys, json; json.dump(sys.argv[1:], open('args.json', 'w'))"
        words = ["--file-appears", "x", "--json", "--help", "--", "-5", "a b", ""]
        self.expect_code(0, "run", "--file-appears", "args.json", *action(code), *words)
        self.assertEqual(json.loads(self.read("args.json")), words)

    def test_rereads(self) -> None:
        self.expect_code(2, "run", *self.PORT, "--rereads", "2", "--pause", "0", *action(NOTHING))
        late = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', %r], stdin=subprocess.DEVNULL, "
                "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)"
                % ("import time; time.sleep(1); " + writes("late.txt", "x")))
        self.expect_code(0, "run", "--file-appears", "late.txt", "--rereads", "300", "--pause", "0.2", *action(late))

    def test_json(self) -> None:
        code = "print('noise');" + writes("config.json", '{"server": {"port": 9090}}')
        result = self.expect_code(2, "run", "--json", *self.PORT, *action(code))
        report = result.json()
        self.assertEqual((report["summary"]["state"], report["summary"]["command_exit_code"]), ("not done", 0))
        self.assertEqual([f["rule_id"] for f in report["findings"]], ["DP-008"])
        (entry,) = report["summary"]["expectations"]
        self.assertEqual(sorted(entry), sorted(["name", "kind", "reads", "want", "before", "now", "outcome", "met"]))
        self.assertEqual((entry["kind"], entry["outcome"], entry["met"]), ("becomes", "different", False))
        self.assertEqual((entry["want"], entry["before"], entry["now"]), ({"value": 8080}, {"value": 80}, {"value": 9090}))

        self.set_port(80)
        good = writes("config.json", '{"server": {"port": 8080}}') + "; import sys; sys.exit(4)"
        report = self.expect_code(1, "run", *self.PORT, "--json", *action(good)).json()
        self.assertEqual((report["summary"]["state"], report["summary"]["command_exit_code"]), ("command failed", 4))


class StepTests(CliCase):
    """expect, done, stop and verify on one record."""

    def test_expect_done_verify(self) -> None:
        self.expect_port()
        self.assertEqual([e["event"] for e in read_record(self.path("task.jsonl"))], ["open", "expect"])
        self.assertIn("NOT DONE: set the port", self.expect_code(2, "done", "task.jsonl").out)
        self.expect_code(1, "verify", "task.jsonl")
        self.set_port(8080)
        self.assertIn("DONE: set the port", self.expect_code(0, "done", "task.jsonl").out)
        self.expect_code(0, "verify", "task.jsonl")
        for port in (8080, 80):                              # closed: it says nothing about the next task
            self.set_port(port)
            result = self.expect_code(2, "done", "task.jsonl")
            self.assertEqual(result.out, "")
            self.assertIn("closed before, as done (set the port)", result.err)
        self.expect_code(2, "verify", "task.jsonl")
        result = self.expect_code(0, "verify", "--record-only", "task.jsonl")
        self.assertIn("outside: not checked", result.out)
        os.remove(self.path("config.json"))
        self.expect_code(2, "done", "task.jsonl")

    def test_stop(self) -> None:
        self.expect_port()
        self.usage_error("stop", "task.jsonl")
        self.expect_code(2, "stop", "task.jsonl", "--why", "")
        result = self.expect_code(1, "stop", "task.jsonl", "--why", "port is taken")
        self.assertIn("port is taken", result.out)
        self.assertFalse(result.out.startswith("DONE"))
        self.set_port(8080)
        self.expect_code(1, "done", "task.jsonl")            # stopped earlier: 1, whatever is so outside
        self.expect_code(2, "stop", "task.jsonl", "--why", "again")
        self.expect_code(1, "verify", "task.jsonl")

    def test_the_next_step_is_named(self) -> None:
        for command in (["done", "missing"], ["stop", "missing", "--why", "x"]):
            result = self.expect_code(2, *command)
            self.assertIn("expect", result.err)
            self.assertNotIn("Error", result.err)
        self.expect_port()
        result = self.expect_code(2, "expect", "task.jsonl", "--task", "another", *self.PORT)
        self.assertIn("done or stop", result.err)
        self.assertIn("new name", result.err)

    def test_stop_does_not_reopen_a_finished_task(self) -> None:
        self.expect_port()
        self.set_port(8080)
        self.expect_code(0, "done", "task.jsonl")
        before = self.read("task.jsonl")
        self.expect_code(2, "stop", "task.jsonl", "--why", "late")
        self.assertEqual(self.read("task.jsonl"), before)

    def test_no_half_record_after_a_refusal(self) -> None:
        for flags in (["--file-gone", "missing"], [*self.PORT, "--file-gone", "missing"],
                      ["--file-stays", "config.json", "--file-changes", "config.json"], ["--folder-stays", "."]):
            with self.subTest(flags):
                self.expect_code(2, "expect", "task.jsonl", "--task", "t", *flags)
                self.assertEqual(self.files(), ["config.json"])
        self.usage_error("expect", "task.jsonl", "--task", "t")
        self.assertEqual(self.files(), ["config.json"])

    def test_an_existing_record_is_left_alone(self) -> None:
        self.write("task.jsonl", "mine\n")
        self.expect_code(2, "expect", "task.jsonl", "--task", "t", *self.PORT)
        self.assertEqual(self.read("task.jsonl"), b"mine\n")

    def test_unreadable_records(self) -> None:
        self.write("empty", "")
        self.write("words", "hello\n")
        good = b"".join(support.line_of(e) for e in good_events(self.dir))
        self.write("cut", good[:-5])
        self.write("binary", b"\xff\xfe\x00\x01\x02")
        os.mkdir(self.path("folder"))
        for name in ("missing", "empty", "words", "cut", "binary", "folder"):
            for command in (["done", name], ["stop", name, "--why", "x"], ["verify", name]):
                with self.subTest(command):
                    result = self.expect_code(2, *command)
                    self.assertTrue(result.err.strip(), "nothing on stderr")
                    self.assertNotIn("DONE:", result.out.replace("NOT DONE:", ""))
        report = self.expect_code(2, "verify", "missing", "--json").json()
        self.assertEqual(report["summary"]["verdict"], "unknown")
        self.assertEqual([f["rule_id"] for f in report["findings"]], ["DP-011"])

    def test_done_with_a_missing_base_folder(self) -> None:
        self.write("place/old.txt", "x")
        self.expect_code(0, "expect", self.path("task.jsonl"), "--task", "t", "--file-gone", "old.txt", cwd=self.path("place"))
        os.remove(self.path("place", "old.txt"))
        os.rename(self.path("place"), self.path("elsewhere"))
        self.expect_code(2, "done", "task.jsonl")

    def test_done_after_done_with_a_missing_base_folder(self) -> None:
        self.write("place/old.txt", "x")
        self.expect_code(0, "expect", self.path("task.jsonl"), "--task", "t", "--file-gone", "old.txt", cwd=self.path("place"))
        os.remove(self.path("place", "old.txt"))
        self.expect_code(0, "done", "task.jsonl")
        os.rename(self.path("place"), self.path("elsewhere"))
        self.expect_code(2, "done", "task.jsonl")

    def test_done_cannot_use_a_reader_it_does_not_have(self) -> None:
        events = good_events(self.dir)
        events[1]["reader"] = {"type": "own", "name": "port"}
        for name, part in (("open.jsonl", events[:2]), ("closed.jsonl", events)):
            write_record(self.path(name), part)
            self.assertEqual(self.expect_code(0 if part is events else 1, "verify", "--record-only", name).err, "")
            result = self.expect_code(2, "done", name)
            self.assertFalse(result.out.startswith("DONE"), result.out)

    def test_the_working_folder_does_not_matter(self) -> None:
        self.expect_port()
        self.write("other/config.json", '{"server": {"port": 8080}}')
        self.expect_code(2, "done", self.path("task.jsonl"), cwd=self.path("other"))
        self.set_port(8080)
        os.remove(self.path("other", "config.json"))
        self.expect_code(0, "done", self.path("task.jsonl"), cwd=self.path("other"))

    def test_an_attempt_that_broke_off(self) -> None:
        write_record(self.path("task.jsonl"), good_events(self.dir)[:3])
        self.expect_code(1, "verify", "task.jsonl")
        self.expect_code(2, "done", "task.jsonl")
        self.set_port(8080)
        self.expect_code(0, "done", "task.jsonl")
        self.expect_code(0, "verify", "task.jsonl")

    def test_a_tampered_record_is_never_done(self) -> None:
        events = good_events(self.dir)
        events[6]["readings"] = {"port": {"value": 80}}
        write_record(self.path("task.jsonl"), events)
        self.set_port(8080)
        for command in (["done", "task.jsonl"], ["verify", "task.jsonl"], ["verify", "--record-only", "task.jsonl"]):
            self.expect_code(2, *command)


class VerifyTests(CliCase):
    def setUp(self) -> None:
        super().setUp()
        self.set_port(8080)
        events = good_events(self.dir)
        write_record(self.path("good.jsonl"), events)
        write_record(self.path("open.jsonl"), events[:2])
        stopped = {"event": "stopped", "why": "port is taken", "readings": {"port": {"value": 80}},
                   "outcomes": {"port": "unchanged"}}
        write_record(self.path("stopped.jsonl"), support.renumber(good_events(self.dir)[:5] + [stopped]))
        self.write("bad.jsonl", "x\n")

    def test_exit_codes(self) -> None:
        self.expect_code(0, "verify", "good.jsonl")
        self.expect_code(1, "verify", "open.jsonl")
        self.expect_code(1, "verify", "stopped.jsonl")
        self.expect_code(2, "verify", "bad.jsonl")

    def test_the_worst_of_several_records_decides(self) -> None:
        self.expect_code(0, "verify", "good.jsonl", "good.jsonl")
        self.expect_code(1, "verify", "good.jsonl", "stopped.jsonl", "good.jsonl")
        for order in (("bad.jsonl", "good.jsonl"), ("good.jsonl", "bad.jsonl"), ("open.jsonl", "missing", "good.jsonl")):
            self.expect_code(2, "verify", *order)

    def test_json(self) -> None:
        result = self.expect_code(2, "verify", "--json", "good.jsonl", "stopped.jsonl", "bad.jsonl")
        report = result.json()
        self.assertEqual(report["source"], ["good.jsonl", "stopped.jsonl", "bad.jsonl"])
        self.assertEqual([f["rule_id"] for f in report["findings"]], ["DP-014", "DP-011"])
        records = report["summary"]["records"]
        self.assertEqual([(r["record"], r["state"]) for r in records[:2]], [("consistent", "done"), ("consistent", "stopped")])
        self.assertEqual((records[0]["outside"], records[0]["task"]), ("matches", "set the port"))
        self.assertEqual([e["name"] for e in records[0]["expectations"]], ["port"])
        self.assertEqual(records[2]["record"], "unreadable")
        self.assertEqual(self.expect_code(0, "verify", "--json", "good.jsonl").json()["summary"]["verdict"], "healthy")
        self.assertEqual(self.expect_code(1, "verify", "--json", "open.jsonl").json()["summary"]["verdict"], "needs-attention")
        self.set_port(80)
        self.assertEqual(self.expect_code(2, "verify", "--json", "good.jsonl").json()["summary"]["verdict"], "unhealthy")

    def test_the_folder_was_moved(self) -> None:
        self.write("place/old.txt", "x")
        self.expect_code(0, "expect", self.path("moved.jsonl"), "--task", "t", "--file-gone", "old.txt", cwd=self.path("place"))
        os.remove(self.path("place", "old.txt"))
        self.expect_code(0, "done", "moved.jsonl")
        os.rename(self.path("place"), self.path("elsewhere"))
        self.expect_code(2, "verify", "moved.jsonl")
        self.expect_code(0, "verify", "--base", "elsewhere", "moved.jsonl")
        self.expect_code(2, "verify", "--base", "nowhere", "moved.jsonl")

    def test_disable(self) -> None:
        self.expect_code(0, "expect", "kept.jsonl", "--task", "t", "--file-stays", "config.json")
        self.expect_code(0, "done", "kept.jsonl")
        self.expect_code(1, "verify", "kept.jsonl")
        self.expect_code(0, "verify", "--disable", "DP-015", "kept.jsonl")
        for name in ("open.jsonl", "stopped.jsonl"):
            self.expect_code(1, "verify", "--disable", "DP-015", name)
        for number in range(1, 18):                          # a task without its end is never healthy
            if number != 15:
                self.usage_error("verify", "--disable", "DP-%03d" % number, "good.jsonl")
        for value in ("DP-000", "DP-15", "dp-015", "DP-015 ", "", "all", "no-change-shown", "DP-015,DP-011", "DP-015\n"):
            with self.subTest(repr(value)):
                self.usage_error("verify", "--disable", value, "good.jsonl")

    def test_the_same_twice_gives_the_same_bytes(self) -> None:
        for args in (["verify", "--json", "good.jsonl", "stopped.jsonl", "bad.jsonl"], ["verify", "good.jsonl", "open.jsonl"]):
            one = self.command(*args, env=support.environment(PYTHONHASHSEED="1"))
            two = self.command(*args, env=support.environment(PYTHONHASHSEED="2"))
            self.assertTrue(one.raw)
            self.assertEqual((one.raw, one.err, one.code), (two.raw, two.err, two.code))


class JsonShapeTests(CliCase):
    def shape(self, code: int, *args: str) -> dict:
        result = self.expect_code(code, *args)
        report = result.json()
        self.assertEqual(sorted(report), ["findings", "source", "summary", "tool", "version"])
        self.assertEqual(report["tool"], "doneproof")
        self.assertIsInstance(report["source"], list)
        self.assertEqual(report["summary"]["exit_code"], code)
        for finding in report["findings"]:
            self.assertEqual(sorted(finding), ["hint", "message", "rule_id", "severity", "where"])
            self.assertIn(finding["severity"], ("HIGH", "MEDIUM"))
        return report

    def test_every_command_prints_one_document(self) -> None:
        report = self.shape(0, "expect", "task.jsonl", "--task", "t", "--json", *self.PORT)
        self.assertEqual((report["summary"]["state"], report["findings"]), ("open", []))
        self.assertEqual([e["before"] for e in report["summary"]["expectations"]], [{"value": 80}])
        report = self.shape(2, "expect", "other.jsonl", "--task", "t", "--json", "--file-gone", "missing")
        self.assertEqual([f["rule_id"] for f in report["findings"]], ["DP-001"])
        report = self.shape(2, "done", "task.jsonl", "--json")
        self.assertEqual((report["summary"]["state"], [f["rule_id"] for f in report["findings"]]), ("not done", ["DP-007"]))
        self.set_port(8080)
        report = self.shape(0, "done", "task.jsonl", "--json")
        self.assertEqual((report["summary"]["state"], report["findings"]), ("done", []))
        self.assertEqual([e["outcome"] for e in report["summary"]["expectations"]], ["confirmed"])
        self.shape(2, "done", "task.jsonl", "--json")
        self.set_port(80)
        self.shape(0, "expect", "third.jsonl", "--task", "t", *self.PORT, "--json")
        report = self.shape(1, "stop", "third.jsonl", "--why", "x", "--json")
        self.assertEqual(report["summary"]["state"], "stopped")
        self.shape(1, "done", "third.jsonl", "--json")
        self.shape(2, "stop", "third.jsonl", "--why", "x", "--json")
        self.shape(2, "done", "missing.jsonl", "--json")
        self.shape(2, "verify", "missing.jsonl", "--json")


class UsageTests(CliCase):
    def test_wrong_usage(self) -> None:
        good = ["--task", "t", *self.PORT]
        for args in (
            [], ["finish"], ["--frobnicate"], ["done"], ["verify"], ["expect"], ["done", "a", "b"],
            ["done", "a", "--frobnicate"], ["verify", "a", "--frobnicate"], ["expect", "r", *good, "--frobnicate"],
            ["expect", *good],
            ["expect", "r", "--task", "t", "--file-appears"], ["expect", "r", "--task", "t", "--file-becomes", "config.json"],
            ["expect", "r", "--task", "t", "--json-becomes", "config.json", "server/port"],
            ["expect", "r", "--task", "t", "--text-count", "config.json", "x"],
            ["expect", "r", *good, "--skip", "cache"], ["expect", "r", *good, "--skip"],
            ["verify", "--record-only", "--base", ".", "a"],
            ["expect", "r", "--task", "t", "--file-changes=config.json"], ["expect", "r", "--task", "t", "--file-changes", "--"],
            ["expect", "r", *good, "--rereads", "-1"], ["expect", "r", *good, "--rereads", "x"],
        ):
            with self.subTest(args):
                self.usage_error(*args)
                self.assertEqual(self.files(), ["config.json"])

    def test_a_flag_with_an_equals_sign_is_explained(self) -> None:
        result = self.usage_error("run", "--file-changes=config.json", *action(writes("marker", "x")))
        self.assertIn("space", result.err)
        self.assertEqual(self.files(), ["config.json"])

    def test_wrong_values(self) -> None:
        for flags in (
            ["--file-becomes", "config.json", "abc"], ["--file-becomes", "config.json", "g" * 64],
            ["--text-count", "config.json", "x", "many"], ["--text-count", "config.json", "x", "-1"],
            ["--text-count", "config.json", "x", "1.5"], ["--text-count", "config.json", "x", ""],
            ["--text-count", "config.json", "x", "1_0"], ["--text-count", "config.json", "", "1"],
            ["--json-becomes", "config.json", "server/port", "NaN"],
            ["--json-becomes", "config.json", "server/port", '{"a": 1, "a": 2}'],
            ["--json-becomes", "config.json", "server/port", ""], ["--json-becomes", "config.json", "server/po~rt", "1"],
            ["--file-appears", ""], ["--file-appears", "dist/*.whl"], ["--file-gone", "?.txt"],
            ["--folder-changes", ".", "--skip", "*.log"],
        ):
            with self.subTest(flags):
                self.usage_error("expect", "r", "--task", "t", *flags)
                self.usage_error("run", *flags, *action(writes("marker", "x")))
                self.assertEqual(self.files(), ["config.json"])

    def test_waiting_values(self) -> None:
        for flags in (["--rereads", "-1"], ["--rereads", "1.5"], ["--rereads", ""], ["--pause", "-1"], ["--pause", "nan"],
                      ["--pause", "inf"], ["--pause", "x"],
                      ["--pause", "1e300"]):
            with self.subTest(flags):
                self.usage_error("run", *self.PORT, *flags, *action(writes("marker", "x")))
                self.assertEqual(self.files(), ["config.json"])

    def test_a_word_that_is_not_json_points_to_the_text_flag(self) -> None:
        result = self.usage_error("expect", "r", "--task", "t", "--json-becomes", "config.json", "server/port", "high")
        self.assertIn("--json-becomes-text", result.err)

    def test_a_rewritten_pointer_is_recognised(self) -> None:
        result = self.usage_error("expect", "r", "--task", "t", "--json-becomes", "config.json",
                                  "C:/Program Files/Git/server/port", "8080")
        self.assertIn("server/port", result.err)

    def test_a_rewritten_text_is_recognised(self) -> None:
        # searched for, it is found nowhere, and "0 times" would be a false done
        self.write("app.conf", "root = /var/old\n")
        rewritten = "C:/Program Files/Git/var/old"
        for flags in (["--text-count", "app.conf", rewritten, "0"], ["--text-count", "app.conf", "root=" + rewritten, "0"],
                      ["--json-becomes-text", "config.json", "server/port", rewritten],
                      ["--json-becomes", "config.json", "server/port", '"%s"' % rewritten]):
            with self.subTest(flags):
                call = ["run", "--already-ok", *flags, *action(NOTHING)]
                with mock.patch.dict(os.environ, {"MSYSTEM": "MINGW64"}):
                    os.environ.pop("MSYS_NO_PATHCONV", None)
                    self.assertIn("MSYS_NO_PATHCONV", self.usage_error(*call).err)
                    os.environ["MSYS_NO_PATHCONV"] = "1"
                    self.assertNotIn("MSYS_NO_PATHCONV", self.cli(*call).err)
        with mock.patch.dict(os.environ, {"MSYSTEM": "MINGW64"}):
            os.environ.pop("MSYS_NO_PATHCONV", None)
            for rewritten in ("nul", "log=nul", ">nul", "/TODO"):     # typed as /dev/null and //TODO
                with self.subTest(rewritten):
                    flags = ["--text-count", "app.conf", rewritten, "1"]
                    self.assertIn("MSYS_NO_PATHCONV", self.usage_error("run", "--already-ok", *flags, *action(NOTHING)).err)
            for untouched in ("http://a.example/b", "null", "annul", "a/b", "//TODO"):
                with self.subTest(untouched):
                    self.expect_code(0, "run", "--already-ok", "--text-count", "app.conf", untouched, "0", *action(NOTHING))

    def test_help_never_hides_that_nothing_was_done(self) -> None:
        for args in (["run", "--file-changes", "x", "psql", "-h", "db"], ["run", "--file-changes", "x", "psql", "-hdb"],
                     ["run", "--file-appears", "x", "tool", "--help"], ["run", "--file-appears", "--", "tool", "--help"],
                     ["run", "-hdb"], ["done", "task.jsonl", "--help"], ["--version", "verify", "a"]):
            with self.subTest(args):
                self.usage_error(*args)

    def test_help_of_every_command(self) -> None:
        for command in ("run", "expect", "done", "stop", "verify"):
            result = self.expect_code(0, command, "--help")
            self.assertTrue(result.out.strip())


class SafetyTests(CliCase):
    def test_console_safety(self) -> None:
        odd = "a" + chr(0x202E) + chr(0xE9)
        for encoding in ("cp1252", "ascii"):
            env = support.environment(PYTHONIOENCODING=encoding)
            for args in (["expect", "r.jsonl", "--task", odd, "--file-gone", odd + ".txt"], ["verify", odd],
                         ["expect", "r.jsonl", "--task", odd, "--json", "--file-gone", odd + ".txt"]):
                result = self.command(*args, env=env)
                self.assertEqual(result.code, 2, result)
                self.assertTrue(result.raw.isascii(), result.raw)
                self.assertRegex(result.out + result.err, r"a<U\+202E><U\+00E9>|a\\u202e\\u00e9")
                if "--json" in args:
                    result.json()

    def test_an_unexpected_error_ends_with_2(self) -> None:
        self.expect_port("a.jsonl")
        self.set_port(8080)
        for error in (RuntimeError("boom"), OSError(28, "No space left on device"), KeyboardInterrupt(), MemoryError()):
            with self.subTest(type(error).__name__):
                with mock.patch("os.fsync", side_effect=error):
                    result = self.expect_code(2, "done", "a.jsonl")
                self.assertTrue(result.err.strip())
                self.assertNotRegex(result.out, r"(?m)^DONE")
                write_record(self.path("a.jsonl"), read_record(self.path("a.jsonl"))[:2])


if __name__ == "__main__":
    unittest.main()
