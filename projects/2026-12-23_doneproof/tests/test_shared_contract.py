"""Shared-contract tests for doneproof.

Three contracts are locked:

1. Package surface: the names every project of the lab exports, and the documented names of this library.
2. ``python -m doneproof``: --help 0, --version 0, unknown flag 2, results on stdout, diagnostics on stderr.
3. Documents: the rule table and the flag table of the README equal the code, every README example behaves as
   shown, the example script runs, project.json and pyproject.toml say the same as the package.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import unittest
from typing import Dict, List, Tuple

from tests import support
from tests.support import Box, FixedClock

import doneproof as dp
from doneproof.cli import main

PUBLIC = (
    "__version__", "Severity", "Verdict", "Finding", "ScanResult", "Rule", "ALL_RULES",
    "Run", "Attempt", "resume", "verify", "Check",
    "ABSENT", "Reader", "Reading", "path_kind", "file_sha256", "json_value", "text_count", "folder_sha256",
    "Status", "Report", "DoneproofError", "RunError", "ExpectationRefused", "AttemptRefused", "NotDone", "RecordError",
)

RULES = {
    "DP-001": "shows-nothing", "DP-002": "cannot-both-be", "DP-003": "unsteady", "DP-004": "moved", "DP-005": "same-try",
    "DP-006": "in-doubt", "DP-007": "unchanged", "DP-008": "different", "DP-009": "lost", "DP-010": "unread",
    "DP-011": "record-unreadable", "DP-012": "record-contradicts-itself", "DP-013": "still-open", "DP-014": "stopped",
    "DP-015": "no-change-shown", "DP-016": "not-read-here",
}

FLAGS = {
    "--file-appears": 1, "--empty-file-appears": 1, "--file-gone": 1, "--file-changes": 1, "--file-stays": 1,
    "--file-becomes": 2, "--json-becomes": 3, "--json-becomes-text": 3, "--text-count": 3,
    "--folder-changes": 1, "--folder-stays": 1,
}


def text_of(name: str) -> str:
    with open(os.path.join(support.PROJECT, name), encoding="utf-8") as f:
        return f.read()


def not_installed() -> Dict[str, str]:
    """An environment in which the package is not on the path, as for a reader who just opened the folder."""
    env = support.environment()
    del env["PYTHONPATH"]
    return env


def table(text: str, first: str) -> List[List[str]]:
    """The rows of the first table whose head begins with this cell, without the two head lines."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if re.match(r"\| *%s *\|" % re.escape(first), line):
            rows = []
            for row in lines[number + 2:]:
                if not row.startswith("|"):
                    break
                rows.append([cell.strip() for cell in row.strip().strip("|").split("|")])
            return rows
    raise AssertionError("the README has no table that begins with %r" % first)


def blocks(text: str) -> List[Tuple[str, str]]:
    """All fenced blocks as (language, content)."""
    return re.findall(r"(?ms)^```([a-z]*)\n(.*?)^```$", text)


def package_files(*endings: str) -> List[str]:
    found = []
    for folder, folders, names in os.walk(support.PROJECT):
        folders[:] = sorted(f for f in folders if not f.startswith(".") and f not in ("__pycache__", "build", "dist")
                            and not f.endswith(".egg-info"))
        found += [os.path.join(folder, n) for n in sorted(names) if n.endswith(endings)]
    return found


class PackageSurfaceTests(unittest.TestCase):
    def test_version(self) -> None:
        self.assertRegex(dp.__version__, r"\A[0-9]+\.[0-9]+\.[0-9]+\Z")

    def test_all_names_are_exported(self) -> None:
        for name in PUBLIC:
            self.assertTrue(hasattr(dp, name), name)
            self.assertIn(name, dp.__all__)

    def test_errors(self) -> None:
        for error in (dp.RunError, dp.ExpectationRefused, dp.AttemptRefused, dp.NotDone, dp.RecordError):
            self.assertTrue(issubclass(error, dp.DoneproofError))
        self.assertTrue(issubclass(dp.DoneproofError, Exception))

    def test_enumerations(self) -> None:
        self.assertEqual((dp.Severity.HIGH.value, dp.Severity.MEDIUM.value), ("HIGH", "MEDIUM"))
        self.assertEqual({v.value for v in dp.Verdict}, {"healthy", "needs-attention", "unhealthy", "unknown"})

    def test_rules(self) -> None:
        self.assertEqual([r.id for r in dp.ALL_RULES], list(RULES))
        for rule in dp.ALL_RULES:
            self.assertIsInstance(rule, dp.Rule)

    def test_main_is_callable(self) -> None:
        self.assertTrue(callable(main))


class CommandLineTests(support.TempCase):
    def test_help(self) -> None:
        result = self.command("--help")
        self.assertEqual(result.code, 0, result)
        self.assertIn("doneproof", result.out)
        self.assertRegex(result.out, r"\A[\n -~]*\Z")
        for command in ("run", "expect", "done", "stop", "verify"):
            self.assertIn(command, result.out)

    def test_version(self) -> None:
        result = self.command("--version")
        self.assertEqual((result.code, result.out), (0, "doneproof %s\n" % dp.__version__))

    def test_unknown_flag(self) -> None:
        result = self.command("--definitely-not-a-flag")
        self.assertEqual((result.code, result.out), (2, ""))
        self.assertTrue(result.err.strip())

    def test_json_is_alone_on_stdout(self) -> None:
        result = self.command("run", "--json", "--file-appears", "x", "--", sys.executable, "-c",
                          "print('noise'); open('x', 'w').write('1')")
        self.assertEqual(result.code, 0, result)
        self.assertEqual(result.json()["summary"]["exit_code"], 0)
        self.assertIn("noise", result.err)

    def test_missing_input_is_never_0(self) -> None:
        for command in (["verify", "missing"], ["done", "missing"], ["stop", "missing", "--why", "x"]):
            result = self.command(*command)
            self.assertEqual(result.code, 2, result)
            self.assertTrue(result.err.strip(), result)


class ProjectFileTests(unittest.TestCase):
    def test_project_json(self) -> None:
        project = json.loads(text_of("project.json"))
        self.assertEqual((project["name"], project["slug"], project["kind"]), ("doneproof", "2026-12-23_doneproof", "library"))
        self.assertEqual(project["test_cmd"], "python -m unittest discover -s tests")
        self.assertEqual((project["license"], project["deps"]), ("Apache-2.0", []))

    def test_pyproject(self) -> None:
        text = text_of("pyproject.toml")
        self.assertRegex(text, r'(?m)^version = "%s"$' % re.escape(dp.__version__))
        self.assertRegex(text, r'(?m)^license = "Apache-2\.0"$')
        self.assertRegex(text, r'(?m)^license-files = \["LICENSE"\]$')
        self.assertRegex(text, r'(?m)^doneproof = "doneproof\.cli:main"$')
        self.assertIn("setuptools>=77", text)
        self.assertNotIn("License ::", text)

    def test_every_file_is_printable_ascii(self) -> None:
        files = package_files(".py", ".md", ".json", ".toml") + [os.path.join(support.PROJECT, "LICENSE")]
        self.assertGreater(len(files), 10)
        for name in files:
            with open(name, "rb") as f:
                data = f.read().replace(b"\r\n", b"\n")
            self.assertIsNone(re.search(rb"[^\n -~]", data), name)

    def test_no_year_in_the_code(self) -> None:
        for name in package_files(".py"):
            if os.path.basename(os.path.dirname(name)) == "doneproof":
                with open(name, encoding="utf-8") as f:
                    self.assertIsNone(re.search(r"\b20[23][0-9]\b", f.read()), name)

    def test_quotations_have_the_right_form(self) -> None:
        quotes = [line for line in text_of("DERIVATION.md").splitlines() if line.startswith(">")]
        self.assertTrue(0 < len(quotes) <= 12, len(quotes))
        for line in quotes:
            self.assertRegex(line, r'\A> "[^"]+" \([A-Z]+[0-9]+, (?:section [0-9.]+|part "[^"]+")\)\Z')


class ReadmeTests(support.TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.readme = text_of("README.md")

    def python_block(self, *needles: str) -> str:
        for language, content in blocks(self.readme):
            if language == "python" and all(n in content for n in needles):
                return content
        raise AssertionError("the README has no Python block with %r" % (needles,))

    def test_the_rule_table_equals_the_rules(self) -> None:
        rows = table(self.readme, "id")
        self.assertEqual({row[0].strip("`"): row[1].strip("`") for row in rows}, RULES)
        self.assertEqual([row[0].strip("`") for row in rows], [r.id for r in dp.ALL_RULES])
        for row, rule in zip(rows, dp.ALL_RULES):
            self.assertEqual(row[2], rule.severity.value, rule.id)
            texts = [str(getattr(rule, field.name)) for field in dataclasses.fields(rule)]
            for cell in (row[1], row[3]):
                self.assertTrue(any(cell.replace("`", "") in t.replace("`", "") for t in texts), (rule.id, cell, texts))

    def test_the_flag_table_equals_the_flags(self) -> None:
        rows = [row[0].strip("`").split() for row in table(self.readme, "flag")]
        self.assertEqual({row[0]: len(row) - 1 for row in rows}, FLAGS)
        for command in ("run", "expect"):
            shown = self.cli(command, "--help").out
            for flag in FLAGS:
                self.assertRegex(shown, re.escape(flag) + r"(?![a-z-])", command)

    def test_the_quick_example_prints_what_is_shown(self) -> None:
        found = blocks(self.readme)
        number = next(n for n, (language, content) in enumerate(found) if language == "python" and "run.done()" in content)
        self.write("example.py", found[number][1])
        result = support.python("example.py", cwd=self.dir)
        self.assertEqual((result.code, result.err), (0, ""), result)
        self.assertEqual(result.out, found[number + 1][1])
        self.assertIn("NOT DONE", result.out)

    def test_the_console_example_prints_what_is_shown(self) -> None:
        result = support.python(os.path.join(support.PROJECT, "examples", "wrong_file.py"), cwd=self.dir,
                                env=not_installed())
        self.assertEqual((result.code, result.err), (0, ""), result)
        time = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
        printed = re.sub(time, "TIME", result.out)
        shown = [re.sub(time, "TIME", content) for _, content in blocks(self.readme) if "Read at" in content
                 or content.startswith("$ python -m doneproof run")]
        self.assertEqual(len(shown), 2)
        refused, confirmed = shown[0].split("\n", 1)[1], shown[1]         # without the line with the command
        self.assertIn(refused + "exit code 2\n", printed)
        self.assertIn(confirmed + "exit code 0\n", printed)

    def test_the_record_example_prints_what_is_shown(self) -> None:
        content = next(c for _, c in blocks(self.readme) if c.startswith("$ python -m doneproof verify"))
        command, shown = content.split("\n", 1)
        result = self.cli(*shlex.split(command)[4:], cwd=support.PROJECT)
        self.assertEqual((result.code, result.out), (0, shown), result)

    def test_the_agent_loop(self) -> None:
        def wrong_file(port: int) -> str:
            self.set_port(port, "config.local.json")
            return "OK"

        def right_file(port: int) -> str:
            self.set_port(port)
            return "OK"

        self.set_port(80)
        run = dp.Run("set the port", base=self.dir, clock=FixedClock())
        run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)
        names = {"dp": dp, "run": run}
        exec(compile(self.python_block("def finish(", "def act("), "README.md", "exec"), names)
        finish, act = names["finish"], names["act"]
        self.assertTrue(finish().startswith("NOT DONE"))
        self.assertIn("unchanged", act(wrong_file, {"port": 8080}))
        self.assertIn("attempt 1", act(wrong_file, {"port": 8080}))            # refused: the same try
        self.assertIn("unchanged", act(wrong_file, {"port": 8080}, "the disk was full"))
        self.assertTrue(finish().startswith("NOT DONE"))
        self.write("config.json", "{")                                         # damaged, and then repaired by the agent
        self.assertIn("could not be read", act(right_file, {"port": 80}))
        self.assertIn("-> 80, expected 8080", act(right_file, {"port": 80}))
        self.set_port(81)                                                      # somebody else was here
        refused = act(right_file, {"port": 8080})
        self.assertIn("81", refused)
        self.assertNotIn("confirmed", refused)
        self.assertIn("confirmed", act(right_file, {"port": 8080}))
        self.assertTrue(finish().startswith("DONE"))

    def test_the_example_with_a_reader_of_ones_own(self) -> None:
        box = Box("open")
        run = dp.Run("close the ticket")
        exec(self.python_block("fetch_ticket"), {"run": run, "dp": dp, "fetch_ticket": lambda number: {"status": box()}})
        with self.assertRaises(dp.NotDone):
            run.done()
        box.value = "closed"
        self.assertEqual(run.done().state, "done")

    def documented(self, command: str) -> List[List[str]]:
        """The words of every documented call of this command, without the remark behind it."""
        found = []
        for _, content in blocks(self.readme):
            for line in content.splitlines():
                if line.startswith("python -m doneproof %s " % command):
                    found.append(shlex.split(re.split(r"\s{2,}\(", line)[0])[3:])
        self.assertTrue(found, "the README shows no call of %s" % command)
        return found

    def test_the_documented_run(self) -> None:
        for words in self.documented("run"):
            words = words[:words.index("--")]
            for text, code in (("2.1.0", 0), ("2.0.9", 2), ("2.0.0", 2)):
                self.write("package.json", '{"version": "2.0.0"}')
                self.write("tests/test_app.py", "1")
                release = [sys.executable, "-S", "-c", "open('package.json', 'w').write(%r)" % json.dumps({"version": text})]
                self.assertEqual(self.cli(*words, "--", *release).code, code)

    def test_the_documented_steps(self) -> None:
        (expect,), (stop,), (verify,) = (self.documented(c) for c in ("expect", "stop", "verify"))
        done = ["done", expect[1]]
        self.set_port(80)
        self.assertEqual(self.cli(*expect).code, 0)
        self.assertEqual(self.cli(*done).code, 2)
        self.assertEqual(self.cli(*stop).code, 1)
        self.assertEqual(self.cli(*verify).code, 1)
        os.remove(self.path(expect[1]))
        self.assertEqual(self.cli(*expect).code, 0)
        self.set_port(8080)
        self.assertIn(done, self.documented("done"))
        self.assertEqual(self.cli(*done).code, 0)
        self.assertEqual(self.cli(*verify).code, 0)

    @unittest.skipUnless(shutil.which("sh"), "needs a POSIX shell")
    def test_the_finish_script(self) -> None:
        script = next(content for _, content in blocks(self.readme) if content.startswith("#!/bin/sh"))
        self.assertIn("python -m doneproof done", script)
        self.write("finish.sh", script.replace("python -m", '"%s" -m' % sys.executable.replace("\\", "/")))

        def finish() -> int:
            return subprocess.run([shutil.which("sh"), "finish.sh"], cwd=self.dir, env=support.environment(),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=300).returncode

        self.assertEqual(finish(), 2)                                          # nothing written down, nothing confirmed
        self.set_port(80)
        self.assertEqual(self.cli(*self.documented("expect")[0]).code, 0)
        self.assertEqual(finish(), 2)
        self.set_port(8080)
        self.assertEqual(finish(), 0)
        self.assertEqual(finish(), 2)                                          # the next task: nothing written down yet
        self.set_port(80)
        self.assertEqual(self.cli(*self.documented("expect")[0]).code, 0)
        self.assertEqual(self.cli(*self.documented("stop")[0]).code, 1)
        self.assertEqual(finish(), 1)                                          # given up: the agent may leave, once
        self.assertEqual(finish(), 2)
        self.assertEqual(len([n for n in os.listdir(self.dir) if n.startswith("closed-")]), 2)
        self.write("finish.sh", script.replace("python -m", "no-such-interpreter -m"))
        self.assertEqual(finish(), 2)


class ExampleTests(support.TempCase):
    def test_the_example_script(self) -> None:
        before = package_files("")
        result = support.python(os.path.join(support.PROJECT, "examples", "finish_tool.py"), cwd=self.dir,
                                env=not_installed())
        self.assertEqual(result.code, 0, result)
        self.assertNotIn("Traceback", result.err)
        self.assertRegex(result.out, r"(?m)\bNOT DONE: ")
        self.assertRegex(result.out, r"(?m)(?<!NOT )\bDONE: ")
        self.assertEqual(package_files(""), before, "the example left something in the checkout")


class InProcessTests(unittest.TestCase):
    def test_version_through_main(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                code = main(["--version"])
            except SystemExit as e:
                code = e.code
        self.assertIn(code, (0, None))
        self.assertEqual(out.getvalue(), "doneproof %s\n" % dp.__version__)


if __name__ == "__main__":
    unittest.main()
