"""The actionlog CLI.

- ``actionlog --version``        prints version, rc 0.
- ``actionlog --help``           rc 0; after a subcommand it prints
                                 the help of that subcommand.
- ``actionlog verify <path>``    verify the chain; rc 0 clean, rc 2
                                 on any HIGH finding, rc 1 on MEDIUM
                                 only, rc 2 on unreadable input.
                                 ``--require-head`` makes a missing
                                 sidecar HIGH; ``--expect-head`` takes
                                 a head that was noted earlier.
- ``actionlog show <path>``      print each readable record one per
                                 line; rc 1 if a line is damaged.
- ``actionlog recover <path>``   repair what a crash during an append
                                 left; rc 2 if refused.
- ``actionlog append <path> --action <A> --payload <JSON>``
                                 append one record; rc 2 if refused.
- Unknown flag                   rc 2.
- A crash of actionlog itself    rc 2, one line on stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List, Optional, TextIO, Tuple

from . import __version__
from .log import MAX_DEPTH, ActionLog, _is_deeper
from .types import (
    LogError,
    Record,
    ScanResult,
    Severity,
    Verdict,
)


def _render_char(s: str) -> str:
    out = []
    for c in s:
        o = ord(c)
        if 32 <= o < 127:
            out.append(c)
        else:
            out.append("<U+{:04X}>".format(o))
    return "".join(out)


def _build_parser() -> Tuple[
    argparse.ArgumentParser, Dict[str, argparse.ArgumentParser],
]:
    """The parser, and the parsers of the subcommands by name."""
    p = argparse.ArgumentParser(
        prog="actionlog",
        description=(
            "An append-only SHA-256 hash-chained action audit log. "
            "Use as a library; this CLI verifies, shows, repairs, or "
            "appends to a chain."
        ),
    )
    p.add_argument("--version", action="store_true",
                   help="print version and exit")
    sub = p.add_subparsers(dest="command")

    v = sub.add_parser("verify", help="verify the chain at <path>")
    v.add_argument("path", help="path to the actionlog file")
    v.add_argument("--json", action="store_true",
                   help="emit a JSON report")
    v.add_argument("--require-head", action="store_true",
                   help="treat a missing .head sidecar as HIGH")
    v.add_argument("--expect-head", metavar="SEQ:HASH",
                   help="head noted earlier (or only its hash); the "
                        "log must still contain that record")

    s = sub.add_parser("show", help="show each record one per line")
    s.add_argument("path", help="path to the actionlog file")
    s.add_argument("--json", action="store_true",
                   help="emit a JSON array")

    r = sub.add_parser(
        "recover", help="repair what a crash during an append left")
    r.add_argument("path", help="path to the actionlog file")

    a = sub.add_parser("append", help="append one record to the chain")
    a.add_argument("path", help="path to the actionlog file")
    a.add_argument("--action", required=True,
                   help="short action label (e.g. 'tool.call')")
    a.add_argument("--payload", default="{}",
                   help="JSON payload (default '{}'); must be a dict")

    return p, sub.choices


def _help_parser(
    parser: argparse.ArgumentParser,
    commands: Dict[str, argparse.ArgumentParser],
    args: List[str],
) -> argparse.ArgumentParser:
    """The parser whose help was asked for: that of the subcommand, if
    one stands before the help flag, otherwise the main one.
    """
    for a in args:
        if a in ("--help", "-h"):
            break
        if not a.startswith("-"):
            return commands.get(a, parser)
    return parser


def _rc_for_verdict(verdict: Verdict) -> int:
    if verdict == Verdict.HEALTHY:
        return 0
    if verdict == Verdict.NEEDS_ATTENTION:
        return 1
    return 2


def _record_json(record: Optional[Record]) -> Optional[str]:
    """The record as JSON, or None if it is damaged: also one that was
    read but cannot be written, such as a NaN or very deep nesting."""
    if record is None:
        return None
    try:
        return json.dumps(record.to_json(), sort_keys=True,
                          ensure_ascii=True, allow_nan=False)
    except (ValueError, RecursionError):
        return None


def main(
    argv: Optional[List[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
    try:
        return _main(argv, stdout, stderr)
    except Exception as exc:
        try:
            text = ascii(str(exc))[1:-1]
        except Exception:
            text = "(no message)"
        err = stderr if stderr is not None else sys.stderr
        try:
            err.write("actionlog: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            if err is sys.stderr:
                sys.stderr = None
        return 2


def _main(
    argv: Optional[List[str]],
    stdout: Optional[TextIO],
    stderr: Optional[TextIO],
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr

    args = list(sys.argv[1:]) if argv is None else list(argv)
    parser, commands = _build_parser()

    if "--help" in args or "-h" in args:
        _help_parser(parser, commands, args).print_help(file=out)
        return 0
    if "--version" in args:
        out.write("actionlog " + __version__ + "\n")
        return 0

    try:
        ns = parser.parse_args(args)
    except SystemExit as e:
        return int(e.code) if e.code is not None else 0

    if ns.version:
        out.write("actionlog " + __version__ + "\n")
        return 0

    if ns.command is None:
        parser.print_help(file=out)
        return 0

    if ns.command == "verify":
        if not os.path.isfile(ns.path):
            err.write("actionlog: cannot read " + ns.path + "\n")
            return 2
        try:
            log = ActionLog(path=ns.path)
            result = log.verify(
                require_head=ns.require_head,
                expected_head=ns.expect_head,
            )
        except OSError as e:
            err.write("actionlog: cannot verify: " + str(e) + "\n")
            return 2

        if ns.json:
            out.write(json.dumps(result.to_json(), sort_keys=True) + "\n")
        else:
            out.write("ok: " + ("true" if result.ok else "false") + "\n")
            out.write("n_records: " + str(result.n_records) + "\n")
            out.write("head: " + _render_char(result.head or "none") + "\n")
            if not result.ok:
                out.write(
                    "break_seq: " + str(result.break_seq) + "\n"
                )
                out.write(
                    "break_kind: " + _render_char(
                        result.break_kind.value if result.break_kind else "",
                    ) + "\n"
                )
                out.write(
                    "break_detail: " + _render_char(result.break_detail) + "\n"
                )
            for f in result.scan.findings:
                out.write(
                    "  [{sev}] {rid}: {msg}\n".format(
                        sev=_render_char(f.severity.value),
                        rid=_render_char(f.rule_id),
                        msg=_render_char(f.message),
                    )
                )
        return _rc_for_verdict(result.scan.verdict)

    if ns.command == "show":
        if not os.path.isfile(ns.path):
            err.write("actionlog: cannot read " + ns.path + "\n")
            return 2
        try:
            lines = [
                (n, r, _record_json(r))
                for n, r in ActionLog(path=ns.path)._numbered_records()
            ]
        except OSError as e:
            err.write("actionlog: cannot show: " + str(e) + "\n")
            return 2
        damaged = [n for n, _r, text in lines if text is None]
        if ns.json:
            out.write("[" + ", ".join(
                text for _n, _r, text in lines if text is not None
            ) + "]\n")
            for n in damaged:
                err.write("line " + str(n) + ": damaged\n")
        else:
            for n, r, text in lines:
                if text is None:
                    out.write("line " + str(n) + ": damaged\n")
                    continue
                out.write(
                    "seq=" + str(r.seq)
                    + " action=" + _render_char(r.action)
                    + " ts=" + _render_char(r.ts)
                    + "\n"
                )
        return 1 if damaged else 0

    if ns.command == "recover":
        if not os.path.isfile(ns.path):
            err.write("actionlog: cannot read " + ns.path + "\n")
            return 2
        try:
            done = ActionLog.recover(ns.path)
        except (LogError, OSError) as e:
            err.write("actionlog: cannot recover: " + str(e) + "\n")
            return 2
        out.write(done.action + "\n")
        if done.dropped_bytes:
            out.write("dropped_bytes: " + str(done.dropped_bytes) + "\n")
            out.write("dropped_sha256: " + done.dropped_sha256 + "\n")
        return 0

    if ns.command == "append":
        # Before json.loads, whose own limit depends on the Python version.
        if _is_deeper(ns.payload, MAX_DEPTH):
            err.write("actionlog: cannot append: payload is nested more than "
                      + str(MAX_DEPTH) + " levels deep\n")
            return 2
        try:
            payload = json.loads(ns.payload)
        except ValueError as e:
            err.write("actionlog: --payload is not JSON: " + str(e) + "\n")
            return 2
        if not isinstance(payload, dict):
            err.write("actionlog: --payload must be a JSON object\n")
            return 2
        try:
            log = ActionLog(path=ns.path)
            rec = log.append(action=ns.action, payload=payload)
        except (LogError, OSError) as e:
            err.write("actionlog: cannot append: " + str(e) + "\n")
            return 2
        out.write(json.dumps(rec.to_json(), sort_keys=True) + "\n")
        return 0

    err.write("actionlog: unknown command " + str(ns.command) + "\n")
    return 2
