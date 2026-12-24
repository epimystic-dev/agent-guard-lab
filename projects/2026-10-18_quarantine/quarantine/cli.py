"""The quarantine CLI.

- ``quarantine scan <path>``       verify-style report (rule hits).
- ``quarantine wrap  <path>``      write the rendered-for-prompt form
                                   to stdout, with a header carrying
                                   provenance / source.
- ``quarantine --help``            exits 0; after a subcommand it
                                   prints the help of that subcommand.
- ``quarantine --version``         exits 0.

Exit codes of scan: 0 clean (no hits), 1 for MEDIUM/LOW hits only, 2
for any HIGH hit. wrap exits 0 whatever the rules found. Both exit 2
for unreadable input, for an unknown flag and for an internal error.

Both cut a text that is longer than --max-chars. scan reports that as
QN-017; wrap says so on stderr.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Dict, List, Optional, TextIO, Tuple

from . import __version__
from .rules import MAX_CHARS
from .types import Provenance, Verdict
from .wrap import verify as _verify, wrap as _wrap


def _render_char(ch: str) -> str:
    out = []
    for c in ch:
        o = ord(c)
        if 32 <= o < 127:
            out.append(c)
        else:
            out.append("<U+{:04X}>".format(o))
    return "".join(out)


def _cannot_read(path: str, error: OSError) -> str:
    # Both can contain a line break, and the message is one line.
    return "quarantine: cannot read {}: {}\n".format(
        _render_char(path), _render_char(str(error)))


def _notice(err: Optional[TextIO], text: str) -> None:
    """Write a line that is no failure if it cannot be written."""
    try:
        err.write(text)  # type: ignore[union-attr]
        err.flush()  # type: ignore[union-attr]
    except (AttributeError, OSError, ValueError):
        # Python would flush sys.stderr again at exit and end with 120.
        if err is sys.stderr:
            sys.stderr = None  # type: ignore[assignment]


def _max_chars(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(
            "must be a whole number of at least 1")
    return number


def _build_parser() -> Tuple[
    argparse.ArgumentParser, Dict[str, argparse.ArgumentParser],
]:
    """The parser, and the parsers of the subcommands by name."""
    p = argparse.ArgumentParser(
        prog="quarantine",
        description=(
            "Provenance-wrapping and heuristic imperative-neutralisation "
            "for untrusted ingested text. Use as a library; this CLI "
            "scans a file or writes the wrapped form to stdout."
        ),
    )
    p.add_argument("--version", action="store_true",
                   help="print version and exit")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a file and report hits")
    s.add_argument("path", help="path to a text file to scan")
    s.add_argument("--json", action="store_true",
                   help="emit a JSON report")

    w = sub.add_parser("wrap", help="write the wrapped-for-prompt form")
    w.add_argument("path", help="path to a text file to wrap")
    w.add_argument("--provenance", default="unknown",
                   choices=[p.value for p in Provenance],
                   help="declared provenance of the input (default: unknown)")
    w.add_argument("--source", default="",
                   help="optional source identifier (URL, path, id)")

    for command in (s, w):
        command.add_argument(
            "--max-chars", type=_max_chars, default=MAX_CHARS, metavar="N",
            help="cut the text to at most N characters "
                 "(default: %(default)s)")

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


def _read_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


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
            err.write("quarantine: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            if err is sys.stderr:
                sys.stderr = None
        return 2


def _main(
    argv: Optional[List[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr

    args = list(sys.argv[1:]) if argv is None else list(argv)
    parser, commands = _build_parser()

    # argparse's --help / --version write to the real sys.stdout and
    # call sys.exit(); intercept them so the captured stdout is used.
    if "--help" in args or "-h" in args:
        _help_parser(parser, commands, args).print_help(file=out)
        return 0
    if "--version" in args:
        out.write("quarantine " + __version__ + "\n")
        return 0

    try:
        ns = parser.parse_args(args)
    except SystemExit as e:
        return int(e.code) if e.code is not None else 0

    if ns.version:
        out.write("quarantine " + __version__ + "\n")
        return 0

    if ns.command is None:
        parser.print_help(file=out)
        return 0

    if ns.command == "scan":
        try:
            text = _read_file(ns.path)
        except OSError as e:
            err.write(_cannot_read(ns.path, e))
            return 2
        result = _verify(text, max_chars=ns.max_chars)
        if ns.json:
            out.write(json.dumps({
                "path": ns.path,
                "verdict": result.verdict.value,
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "message": f.message,
                        "where": f.where,
                    } for f in result.findings
                ],
            }, ensure_ascii=True, sort_keys=True) + "\n")
        else:
            out.write("verdict: " + result.verdict.value + "\n")
            for f in result.findings:
                out.write(
                    "  [{sev}] {rid}: {msg}\n".format(
                        sev=_render_char(f.severity.value),
                        rid=_render_char(f.rule_id),
                        msg=_render_char(f.message),
                    )
                )

        if result.verdict == Verdict.HEALTHY:
            return 0
        if result.verdict == Verdict.UNHEALTHY:
            return 2
        if result.verdict == Verdict.NEEDS_ATTENTION:
            return 1
        return 2

    if ns.command == "wrap":
        try:
            text = _read_file(ns.path)
        except OSError as e:
            err.write(_cannot_read(ns.path, e))
            return 2
        prov = Provenance(ns.provenance)
        q = _wrap(text, provenance=prov, source=ns.source,
                  max_chars=ns.max_chars)
        # A redirected stream may have a code page that cannot hold the
        # text. The input was read as UTF-8, and it is written as UTF-8.
        if hasattr(out, "reconfigure"):
            out.reconfigure(encoding="utf-8")
        out.write(q.render_for_prompt() + "\n")
        if any(h.rule_id == "QN-017" and not h.detail for h in q.hits):
            _notice(err, "quarantine: text cut to at most {} characters "
                    "(QN-017); --max-chars sets the limit\n".format(
                        ns.max_chars))
        return 0

    err.write("quarantine: unknown command " + str(ns.command) + "\n")
    return 2
