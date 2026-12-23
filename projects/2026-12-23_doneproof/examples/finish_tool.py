"""An agent loop in miniature: the only way to finish is a tool that asks doneproof.

The "model" is a fixed list of decisions, so the example runs without one. It
writes only to a temporary folder. Exit code 0 means the task ended as done.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))    # works without installing

import doneproof as dp  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="doneproof-example-") as folder:
        return work(folder)


def work(folder: str) -> int:
    with open(os.path.join(folder, "config.json"), "w", encoding="utf-8") as f:
        json.dump({"server": {"port": 80}}, f)

    def write_config(name: str, port: int) -> str:
        """The tool of the agent. Its answer is OK whichever file it wrote."""
        with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
            json.dump({"server": {"port": port}}, f)
        return "OK: %s written" % name

    # Written by whoever gives the task, before the agent does anything.
    run = dp.Run("set the server port to 8080", base=folder)
    run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)

    def act(name: str, port: int) -> str:
        try:
            with run.attempt("write_config name=%s port=%d" % (name, port)) as attempt:
                attempt.said(write_config(name, port))
        except dp.AttemptRefused as refusal:
            return str(refusal)
        return "\n".join(status.line() for status in attempt.statuses)

    def finish() -> str:
        try:
            return str(run.done())
        except dp.NotDone as refusal:
            return str(refusal)

    decisions = [
        ("write config.local.json", lambda: act("config.local.json", 8080)),
        ("finish", finish),
        ("write config.local.json again", lambda: act("config.local.json", 8080)),
        ("write config.json", lambda: act("config.json", 8080)),
        ("finish", finish),
    ]
    for words, decision in decisions:
        print("AGENT: %s" % words)
        print(decision())
        print()
    return 0 if run.state == "done" else 2


if __name__ == "__main__":
    raise SystemExit(main())
