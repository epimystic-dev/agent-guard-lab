"""The command line: the same loop for people, scripts and agents that work through a shell."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, TextIO, Tuple

from . import __version__
from .readers import ABSENT, Reader, file_sha256, folder_sha256, json_value, path_kind, text_count
from .rules import rollup
from .run import Check, Run, resume, verify
from .types import DoneproofError, Finding, NotDone, Report, RunError, Severity, Verdict
from .values import BadValue, loads_strict, show, show_lines, told

HELP = ("-h", "--help", "--version")
APPEAR = ("--file-appears", "--empty-file-appears")
NOTHING_EXPECTED = "nothing was expected, so nothing can be confirmed; give at least one expectation"


class Usage(Exception):
    """The command line was not usable. Nothing has been done."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise Usage("%s (%s --help shows the usage)" % (message, self.prog))


# ---- expectations as flags ----


_REWRITTEN = re.compile(r"[A-Za-z]:[/\\](?!/)|(?:\A|[=>])nul\Z|\A/(?!/)")


def _typed(text: str) -> str:
    """The word as it was typed. Some shells on Windows turn /var into C:/Program Files/.../var, /dev/null into nul
    and //x into /x on the way here. A text that nobody typed proves nothing, whether it is found or not."""
    env = os.environ
    if env.get("MSYSTEM") and not env.get("MSYS_NO_PATHCONV") and _REWRITTEN.search(text):
        raise Usage("%s may not be what you typed, because this shell rewrites words with a slash; set "
                    "MSYS_NO_PATHCONV=1 for this command, then every word arrives as you typed it" % text)
    return text


def _json(text: str) -> Any:
    try:
        return loads_strict(_typed(text))
    except BadValue as e:
        raise Usage('%s is not a JSON value (%s). Write 8080, true, null or "text" with its quotes; '
                    "for plain text use --json-becomes-text" % (text, e))


def _whole(text: str) -> int:
    if not text.isascii() or not text.isdigit() or len(text) > 9:
        raise Usage("%s is not a whole number, 0 or more" % text)
    return int(text)


def _field(path: str, pointer: str) -> str:
    return ("%s %s" % (path, pointer.lstrip("/"))).strip()


class Claim(NamedTuple):
    words: str                                                       # what follows the flag
    kind: str
    build: Callable[[List[str], List[str]], Tuple[str, Reader, Any]]    # (words, skip) -> name, reader, value
    help: str


CLAIMS: Dict[str, Claim] = {
    "--file-appears": Claim(
        "PATH", "becomes", lambda w, skip: ("%s appears" % w[0], path_kind(w[0]), "file"),
        "a file that is not there now is there at the end, and not empty"),
    "--empty-file-appears": Claim(
        "PATH", "becomes", lambda w, skip: ("%s appears, empty" % w[0], path_kind(w[0]), "empty file"),
        "the same for a file that must be empty at the end"),
    "--file-gone": Claim(
        "PATH", "becomes", lambda w, skip: ("%s is gone" % w[0], path_kind(w[0]), ABSENT),
        "what is there now is gone at the end"),
    "--file-changes": Claim(
        "PATH", "changes", lambda w, skip: ("%s changes" % w[0], file_sha256(w[0]), None),
        "the file is there at the end, not empty, with other content than now"),
    "--file-stays": Claim(
        "PATH", "stays", lambda w, skip: ("%s stays the same" % w[0], file_sha256(w[0]), None),
        "the file has the same content at the end as now"),
    "--file-becomes": Claim(
        "PATH SHA256", "becomes", lambda w, skip: ("%s has the given content" % w[0], file_sha256(w[0]), w[1]),
        "the file's SHA-256 becomes this value"),
    "--json-becomes": Claim(
        "PATH POINTER JSON", "becomes", lambda w, skip: (_field(w[0], w[1]), json_value(w[0], w[1]), _json(w[2])),
        "a field, such as server/port, becomes this JSON value"),
    "--json-becomes-text": Claim(
        "PATH POINTER TEXT", "becomes", lambda w, skip: (_field(w[0], w[1]), json_value(w[0], w[1]), _typed(w[2])),
        "the same for plain text without JSON quotes, such as version 2.0"),
    "--text-count": Claim(
        "PATH TEXT NUMBER", "becomes",
        lambda w, skip: ("%s in %s" % (json.dumps(w[1]), w[0]), text_count(w[0], _typed(w[1])), _whole(w[2])),
        "the text occurs this often in the file at the end"),
    "--folder-changes": Claim(
        "PATH", "changes", lambda w, skip: ("something in folder %s changes" % w[0], folder_sha256(w[0], skip), None),
        "a name or content in the folder is different at the end, and there is a file in it (the folder may be new)"),
    "--folder-stays": Claim(
        "PATH", "stays", lambda w, skip: ("folder %s stays the same" % w[0], folder_sha256(w[0], skip), None),
        "no name and no content in the folder is different at the end"),
}

Claims = List[Tuple[str, List[str]]]      # flag and words


def _split(argv: List[str]) -> Tuple[Claims, List[str], Optional[List[str]]]:
    """Take out the expectations and the command after "--".

    This comes before argparse, which does not accept a word that begins with a dash after a flag.
    """
    claims: Claims = []
    rest: List[str] = []
    i = 0
    while i < len(argv):
        if argv[i] == "--":
            return claims, rest, argv[i + 1:]
        flag, equals, _ = argv[i].partition("=")
        if equals and flag in CLAIMS:
            raise Usage("write a space and not = after %s: %s %s" % (flag, flag, CLAIMS[flag].words))
        claim = CLAIMS.get(argv[i])
        if claim is None:
            rest.append(argv[i])
            i += 1
            continue
        end = i + 1 + len(claim.words.split())
        if end > len(argv) or argv[i + 1] == "--":
            raise Usage("%s needs: %s" % (argv[i], claim.words))
        claims.append((argv[i], argv[i + 1:end]))
        i = end
    return claims, rest, None


def _write_down(run: Run, claims: Claims, skip: List[str], already_ok: bool) -> None:
    for flag, words in claims:
        claim, path = CLAIMS[flag], words[0]
        if ("*" in path or "?" in path) and not os.path.lexists(path):
            raise Usage("%s: wildcards are not expanded here. Name one file, or use --folder-changes with its folder"
                        % path)
        name, reader, value = claim.build(words, skip)
        if claim.kind == "becomes":
            (run.holds if already_ok else run.becomes)(name, reader, value)
            e = run._state.expectations[name]
            if flag in APPEAR and e.first.state != "absent" and not e.ever_met:
                raise Usage("%s is there already (%s), so it cannot appear; --file-changes is for a file that is there"
                            % (path, e.reader.words(e.first)))
        elif claim.kind == "changes":
            run.changes(name, reader)
        else:
            run.stays(name, reader)


def _parser() -> argparse.ArgumentParser:
    flags = "expectations, for run and expect:\n" + "\n".join(
        "  %-20s %-18s %s" % (flag, claim.words, claim.help) for flag, claim in CLAIMS.items())
    codes = "exit codes: 0 done or as expected, 1 needs a look, 2 not done, refused, unreadable or wrong usage"
    layout = {"allow_abbrev": False, "formatter_class": argparse.RawDescriptionHelpFormatter}
    p = _Parser(prog="doneproof", description="Say done only when a fresh look at the outside says so too.",
                epilog=flags + "\n\n" + codes, **layout)
    p.add_argument("--version", action="version", version="doneproof " + __version__)
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    run = sub.add_parser("run", epilog=flags, **layout,
                         help="run a command and check what it did: run [expectations] -- COMMAND ...")
    expect = sub.add_parser("expect", epilog=flags, **layout, help="write down what should be so, before acting")
    done = sub.add_parser("done", **layout, help="read again and close the record, or refuse")
    stop = sub.add_parser("stop", **layout, help="close the record without claiming it is done")
    check = sub.add_parser("verify", **layout, help="check finished records again")

    for q in (expect, done, stop):
        q.add_argument("record", help="the record file")
    check.add_argument("records", nargs="+", metavar="record", help="record files")
    expect.add_argument("--task", required=True, help="the task in words")
    run.add_argument("--task", help="the task in words; default: the command")
    for q in (run, expect):
        q.add_argument("--skip", action="append", default=[], metavar="NAME",
                       help="leave out files and folders of this name in every folder that is read (repeatable)")
        q.add_argument("--already-ok", action="store_true",
                       help="accept what is already as expected before anything is done; this has no effect on "
                            "--file-changes and --folder-changes, which always need a change")
    for q in (run, done):
        q.add_argument("--rereads", type=_whole, default=0, metavar="N",
                       help="if not as expected, read up to N more times")
        q.add_argument("--pause", type=float, default=0.5, metavar="SECONDS", help="wait this long before each of them")
    stop.add_argument("--why", required=True, help="the reason in words")
    check.add_argument("--record-only", action="store_true", help="do not look at the outside again")
    check.add_argument("--base", help="the folder that relative paths belong to, if it has moved")
    check.add_argument("--disable", action="append", default=[], metavar="RULE",
                       help="leave out DP-015, for tasks that only had to make sure of something")
    for q in (run, expect, done, stop, check):
        q.add_argument("--json", action="store_true", help="print one JSON document")
    return p


# ---- printing ----


class Shell(object):
    """Results go to out, diagnostics to err; both get plain ASCII only."""

    def __init__(self, out: TextIO, err: TextIO, as_json: bool = False):
        self.out, self.err, self.as_json = out, err, as_json

    def say(self, text: str) -> None:
        self.out.write(show_lines(text.split("\n")) + "\n")
        self.out.flush()              # a result that cannot be written must not end with exit code 0

    def complain(self, text: str) -> int:
        self.err.write("doneproof: %s\n" % show_lines(text.split("\n")))
        return 2

    def document(self, source: List[str], findings: Iterable[Finding], summary: Dict[str, Any]) -> None:
        self.say(json.dumps({"tool": "doneproof", "version": __version__, "source": source,
                             "findings": [f.to_json() for f in findings], "summary": summary},
                            sort_keys=True, ensure_ascii=True))

    def report(self, source: str, report: Report, code: int, headline: str = "", **extra: Any) -> int:
        if self.as_json:
            self.document([source], (), dict(report.to_json(), exit_code=code, **extra))
        else:
            self.say(report.text(headline))
        return code

    def refusal(self, source: str, error: DoneproofError, **extra: Any) -> int:
        if self.as_json:
            self.document([source], error.findings, dict(
                extra, state="not done", exit_code=2, message=str(error),
                expectations=[s.to_json() for s in error.statuses]))
        elif isinstance(error, NotDone):
            self.say(str(error))
        if not isinstance(error, NotDone):
            self.complain(str(error))     # nothing was judged: a diagnostic, not a result
        return 2

    def checks(self, checks: List[Tuple[str, Check]], disabled: Iterable[str]) -> int:
        """Print what verify() found."""
        kept = [[f for f in c.scan.findings if f.rule_id not in disabled] for _, c in checks]
        findings = [f for found in kept for f in found]
        code = 2 if any(f.severity == Severity.HIGH for f in findings) else 1 if findings else 0
        if self.as_json:
            unreadable = any(c.record == "unreadable" for _, c in checks)
            verdict = Verdict.UNKNOWN if unreadable else rollup(findings)
            records = [{"source": path, "record": c.record, "outside": c.outside, "state": c.state, "task": c.task,
                        "expectations": [s.to_json() for s in c.statuses]} for path, c in checks]
            self.document([path for path, _ in checks], findings,
                          {"verdict": verdict.value, "exit_code": code, "records": records})
        for (path, c), found in zip(checks, kept):
            if not self.as_json:
                self.say("%s: %s" % (show(path), show(c.task or "(task unknown)")))
                self.say("  record: %s, %s   outside: %s" % (c.record, c.state, c.outside))
                for f in found:
                    self.say("  [%s] %s %s\n         %s" % (f.severity.value, f.rule_id, f.message, f.hint))
            if c.record != "consistent":
                self.complain("%s: %s" % (found[0].where, found[0].message))
        return code


# ---- the commands ----


def _start(sh: Shell, command: List[str]) -> int:
    """Run the command and return its exit code. What it prints goes to err, because out is for the result."""
    program = [shutil.which(command[0]) or command[0]] + command[1:]
    try:
        sh.err.flush()
        try:
            handle = sh.err.fileno()
        except (OSError, ValueError, AttributeError):       # err is not a real file, as in a test
            done = subprocess.run(program, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            sh.err.write(done.stdout.decode("ascii", "backslashreplace"))
            return done.returncode
        return subprocess.run(program, stdout=handle, stderr=handle).returncode
    except (OSError, ValueError) as e:
        raise RunError("the command could not be started: %s" % show(told(e)))


def cmd_run(sh: Shell, ns: argparse.Namespace, claims: Claims, command: Optional[List[str]]) -> int:
    if not command:
        raise Usage("write the command after --, for example: run --file-changes out.txt -- make out.txt")
    code = None
    try:
        run = Run("run %s" % " ".join(command) if ns.task is None else ns.task, rereads=ns.rereads, pause=ns.pause)
        _write_down(run, claims, ns.skip, ns.already_ok)
        code = _start(sh, command)
        report = run.done()
    except DoneproofError as e:
        if code is not None and not sh.as_json:
            sh.say("The command ended with exit code %d%s" % (code, "." if code else ", but:"))
        return sh.refusal("-", e, command_exit_code=code)
    if code == 0:
        return sh.report("-", report, 0, command_exit_code=code)
    return sh.report("-", report, 1, "AS EXPECTED, BUT THE COMMAND FAILED (exit code %d)" % code,
                     state="command failed", command_exit_code=code)


def cmd_expect(sh: Shell, ns: argparse.Namespace, claims: Claims) -> int:
    run = Run(ns.task, record=ns.record)
    try:
        _write_down(run, claims, ns.skip, ns.already_ok)
    except BaseException:
        os.unlink(ns.record)          # made by this call, and nothing has been done yet
        raise
    statuses = run._state.latest()
    if sh.as_json:
        sh.document([ns.record], (), {"state": "open", "exit_code": 0, "expectations": [s.to_json() for s in statuses]})
        return 0
    record = show(ns.record)
    sh.say("Written down in %s. Now act, then run: doneproof done %s" % (record, record))
    for s in statuses:
        want, _, now = s.words
        sh.say("  %s: now %s, %s" % (show(s.name), now, " ".join([s.kind, want]).strip()))
    return 0


def cmd_done(sh: Shell, ns: argparse.Namespace) -> int:
    try:
        run = resume(ns.record, rereads=ns.rereads, pause=ns.pause)
    except RunError:
        check = verify(ns.record, outside=False)
        if check.state != "stopped":  # an end as done was for that task, and must not pass for the next one
            raise
        return sh.checks([(ns.record, check)], ())
    try:
        return sh.report(ns.record, run.done(), 0)
    except NotDone as e:
        return sh.refusal(ns.record, e)


def cmd_stop(sh: Shell, ns: argparse.Namespace) -> int:
    return sh.report(ns.record, resume(ns.record).stop(ns.why), 1)


def cmd_verify(sh: Shell, ns: argparse.Namespace) -> int:
    for rule in ns.disable:
        if rule != "DP-015":
            raise Usage("rule %s cannot be left out, only DP-015 can" % (rule or '""'))
    if ns.record_only and ns.base is not None:
        raise Usage("--base has no meaning with --record-only, which does not look at the outside")
    checks = [(path, verify(path, outside=not ns.record_only, base=ns.base)) for path in ns.records]
    return sh.checks(checks, ns.disable)


def _dispatch(sh: Shell, argv: List[str]) -> int:
    claims, rest, command = _split(argv)
    if any(word in HELP or word.startswith("-h") for word in rest) and (len(argv) > 2 or argv[-1] not in HELP):
        raise Usage("help and version stand alone, and nothing is done then. A command to run comes after --")
    try:
        with contextlib.redirect_stdout(sh.out):
            ns = _parser().parse_args(rest)
    except SystemExit:                # after --help or --version; errors raise Usage
        sh.out.flush()
        return 0
    if ns.command is None:
        raise Usage("which command? run, expect, done, stop or verify; --help shows them")
    if command is not None and ns.command != "run":
        raise Usage("only run takes a command after --")
    if ns.command in ("run", "expect"):
        if not claims:
            raise Usage(NOTHING_EXPECTED)
        if ns.skip and not any(flag.startswith("--folder-") for flag, _ in claims):
            raise Usage("--skip belongs to --folder-changes and --folder-stays")
        if ns.already_ok and not any(CLAIMS[flag].kind == "becomes" for flag, _ in claims):
            raise Usage("--already-ok has no effect on these expectations")
    elif claims:
        raise Usage("expectations belong to run and expect")
    sh.as_json = ns.json
    try:
        if ns.command == "run":
            return cmd_run(sh, ns, claims, command)
        if ns.command == "expect":
            return cmd_expect(sh, ns, claims)
        return {"done": cmd_done, "stop": cmd_stop, "verify": cmd_verify}[ns.command](sh, ns)
    except DoneproofError as e:
        return sh.refusal(ns.record, e)      # run and verify deal with theirs, so there is a record


def main(argv: Optional[List[str]] = None, stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    sh = Shell(sys.stdout if stdout is None else stdout, sys.stderr if stderr is None else stderr)
    try:
        try:
            return _dispatch(sh, list(sys.argv[1:] if argv is None else argv))
        except (Usage, ValueError, TypeError) as e:
            return sh.complain(str(e))
        except KeyboardInterrupt:
            return sh.complain("interrupted; nothing was confirmed")
        except Exception as e:  # noqa: BLE001 - an unexpected error must not look like "done" or "needs a look"
            return sh.complain("internal error, nothing was confirmed: %s" % told(e))
    except (OSError, ValueError, AttributeError):       # stderr is closed; the exit code still tells
        return 2
