"""Shared test helpers for doneproof.

Every test works in a fresh folder made by tempfile.mkdtemp(), outside the
checkout, and removes it again. Time comes from a fixed clock.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Optional

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)


class FixedClock:
    """Returns 10:00:00, 10:00:07, 10:00:14 ... on one fixed day."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> str:
        seconds = self.calls * 7
        self.calls += 1
        return "2026-12-23T%02d:%02d:%02dZ" % (10 + seconds // 3600, seconds // 60 % 60, seconds % 60)


class Box:
    """A reader of the caller's own: returns .value, raises .error, and counts its calls."""

    def __init__(self, value: Any = None) -> None:
        self.value = value
        self.error: Optional[BaseException] = None
        self.calls = 0

    def __call__(self) -> Any:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.value


class Script:
    """A reader that gives one prepared value after the other and then repeats the last one."""

    def __init__(self, *values: Any) -> None:
        self.values = list(values)
        self.calls = 0

    def __call__(self) -> Any:
        value = self.values[min(self.calls, len(self.values) - 1)]
        self.calls += 1
        return value


def look(reader: Any) -> Any:
    """One reading, with relative paths taken from the working folder."""
    return reader.read(os.getcwd())


class Result:
    """What one command-line call gave back."""

    def __init__(self, code: int, out: bytes, err: bytes) -> None:
        self.code = code
        self.raw = out
        self.out = out.decode("ascii", "backslashreplace").replace("\r\n", "\n")
        self.err = err.decode("ascii", "backslashreplace").replace("\r\n", "\n")

    def json(self) -> Dict[str, Any]:
        return json.loads(self.out)

    def __repr__(self) -> str:
        return "exit code %d\nstdout:\n%s\nstderr:\n%s" % (self.code, self.out, self.err)


def environment(**more: str) -> Dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONIOENCODING", None)
    env["PYTHONPATH"] = PROJECT
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(more)
    return env


def python(*args: str, cwd: str, env: Optional[Dict[str, str]] = None) -> Result:
    """Run this interpreter with the package on its path."""
    done = subprocess.run([sys.executable, *args], cwd=cwd, env=env or environment(), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    return Result(done.returncode, done.stdout, done.stderr)


def in_process(args: List[str], cwd: str) -> Result:
    """Call main() in this process, with file descriptors 1 and 2 going to files, so that children are caught too.

    This is the same as a call of its own, without the start of another interpreter.
    """
    from doneproof.cli import main

    before = os.getcwd()
    old = sys.stdout, sys.stderr
    for stream in old:
        stream.flush()
    saved = os.dup(1), os.dup(2)
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            os.dup2(out.fileno(), 1)
            os.dup2(err.fileno(), 2)
            sys.stdout = open(1, "w", encoding="ascii", closefd=False)
            sys.stderr = open(2, "w", encoding="ascii", closefd=False)
            os.chdir(cwd)
            try:
                code = main(list(args))
            except SystemExit as e:
                code = e.code
        finally:
            os.chdir(before)
            for stream in (sys.stdout, sys.stderr):
                stream.flush()
            sys.stdout, sys.stderr = old
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            os.close(saved[0])
            os.close(saved[1])
        out.seek(0)
        err.seek(0)
        return Result(0 if code is None else code, out.read(), err.read())


class TempCase(unittest.TestCase):
    """A test with a folder of its own."""

    def setUp(self) -> None:
        self.dir = os.path.abspath(tempfile.mkdtemp(prefix="doneproof-test-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def path(self, *parts: str) -> str:
        return os.path.join(self.dir, *parts)

    def write(self, name: str, data: Any) -> str:
        """Write text (as UTF-8, line ends as given) or bytes; missing folders are made."""
        full = self.path(*name.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return full

    def read(self, name: str) -> bytes:
        with open(self.path(*name.split("/")), "rb") as f:
            return f.read()

    def set_port(self, port: Any, name: str = "config.json") -> str:
        return self.write(name, json.dumps({"server": {"port": port}}))

    def cli(self, *args: str, cwd: Optional[str] = None) -> Result:
        """Run the command line in this process. No call may ever show a traceback."""
        return self.checked(in_process(list(args), cwd or self.dir), args)

    def command(self, *args: str, env: Optional[Dict[str, str]] = None) -> Result:
        """Run ``python -m doneproof`` as a process of its own."""
        return self.checked(python("-m", "doneproof", *args, cwd=self.dir, env=env), args)

    def checked(self, result: Result, args: Any) -> Result:
        self.assertNotIn("Traceback", result.err, "%r\n%r" % (args, result))
        self.assertNotIn("Traceback", result.out, "%r\n%r" % (args, result))
        return result

    def link(self, target: str, name: str, folder: bool = False) -> str:
        """Make a symbolic link, or skip the test where the system does not allow it."""
        full = self.path(name)
        try:
            os.symlink(target, full, target_is_directory=folder)
        except (OSError, NotImplementedError, AttributeError) as e:
            self.skipTest("symbolic links cannot be made here: %s" % type(e).__name__)
        return full

    def folder_link(self, target: str, name: str) -> str:
        """A link to a folder in the test's folder. On Windows a junction, which needs no special rights."""
        if os.name != "nt":
            return self.link(self.path(target), name, folder=True)
        import _winapi

        _winapi.CreateJunction(os.path.abspath(self.path(target)), self.path(name))
        return self.path(name)


def line_of(event: Dict[str, Any]) -> bytes:
    """One line of a record, written by the format's own rules and not by the package."""
    return (json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def write_record(path: str, events: List[Dict[str, Any]]) -> str:
    with open(path, "wb") as f:
        for event in events:
            f.write(line_of(event))
    return path


def read_record(path: str) -> List[Dict[str, Any]]:
    with open(path, "rb") as f:
        return [json.loads(line) for line in f.read().decode("ascii").splitlines()]


def good_events(base: str) -> List[Dict[str, Any]]:
    """The example record of the format: a wrong first try, a refused end, a right second try, done."""
    clock = FixedClock()
    reader = {"type": "json_value", "path": "config.json", "pointer": "/server/port"}
    events: List[Dict[str, Any]] = [
        {"event": "open", "format": 1, "task": "set the port", "base": base, "repeats": 1},
        {"event": "expect", "name": "port", "kind": "becomes", "reader": reader,
         "want": {"value": 8080}, "first": {"value": 80}},
        {"event": "attempt", "number": 1, "what": "deploy(8080)", "because": None, "repeat_is_safe": False,
         "readings": {"port": {"value": 80}}},
        {"event": "after", "number": 1, "ended": "returned", "said": "OK: port set to 8080",
         "readings": {"port": {"value": 80}}, "outcomes": {"port": "unchanged"}},
        {"event": "not-done", "readings": {"port": {"value": 80}}, "outcomes": {"port": "unchanged"}},
        {"event": "attempt", "number": 2, "what": "write config.json", "because": "deploy() writes another file",
         "repeat_is_safe": False, "readings": {"port": {"value": 80}}},
        {"event": "after", "number": 2, "ended": "returned", "said": "OK",
         "readings": {"port": {"value": 8080}}, "outcomes": {"port": "confirmed"}},
        {"event": "done", "readings": {"port": {"value": 8080}}, "outcomes": {"port": "confirmed"}},
    ]
    for event in events:
        event["at"] = clock()
    return renumber(events)


def renumber(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    for number, event in enumerate(events, 1):
        event["n"] = number
        event.setdefault("at", "2026-12-23T11:00:00Z")
    return events


def rules_of(findings: Any) -> List[str]:
    return [f.rule_id for f in findings]
