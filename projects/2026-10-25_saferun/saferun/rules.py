"""The saferun shape-check rule registry.

Rules are static invariants an argv + runner config must satisfy
before the subprocess is spawned. They are not a security claim about
what the subprocess does once it is running; they are a tripwire for
the specific class of mistakes that GuardFall-style agent-safety
filters are supposed to prevent but structurally cannot (string input,
shell=True, unbounded output, unbounded time, inherited environment).

A caller can run the shape check without executing anything via
``runner.verify(argv)``. A refusal from ``runner.run(argv)`` always
carries the same ScanResult.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .types import Finding, Rule, ScanResult, Severity, Verdict


# Shell metacharacters that would be interpreted by sh/bash/cmd if
# an argv were ever joined into a string and fed through shell=True.
# saferun never does that, but we still surface them so a caller
# notices if upstream code is building argv from untrusted text.
# (Windows itself starts cmd.exe for a batch file; SR-011 covers that.)
#
# This set is narrow by design: only the control / substitution
# operators that CHANGE control flow or substitute values under a
# shell. Parentheses, quotes, asterisks, question marks, brackets,
# braces, hash, tilde and exclamation are omitted because they
# appear routinely in benign non-shell argv elements (python
# expressions, SQL, globs the program itself expands).
_SHELL_METACHARS = set("|&;<>$`\n\r")

# cmd.exe variable substitution. Under cmd.exe shell=True, a token
# of the shape '%NAME%' is replaced with the value of environment
# variable NAME before the program ever sees the argv element. This
# is the Windows parallel of bash '$VAR' substitution, which the
# bare-character set above already catches via '$'. A naive '%' in
# _SHELL_METACHARS would be unusably noisy (Python format strings
# like '%s' % x, URL-encoded bytes like '%20', literal percentages
# like '50%') so the check is pattern-shaped: a '%' followed by a
# C-identifier followed by a closing '%'. That matches the only
# shape cmd.exe would actually substitute while leaving every
# benign '%' usage unflagged. The pattern is also what '%%' escapes
# to in cmd.exe (a literal '%'), so a '%%' pair does not match.
_CMD_VARSUB_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]*%")

# Characters that cmd.exe interprets in the arguments of a batch file,
# in addition to everything below U+0020. SR-011 refuses them and does
# not try to escape: cmd.exe has no complete way to escape them.
_BATCH_UNSAFE = set('&|<>^%!()"')


ALL_RULES: Tuple[Rule, ...] = (
    Rule("SR-001", Severity.HIGH,
         "argv must be a list / tuple of strings, not a string "
         "(a string implies shell=True semantics; forbidden)"),
    Rule("SR-002", Severity.HIGH,
         "argv[0] (resolved to its basename) is not in the "
         "configured allowed_commands allowlist"),
    Rule("SR-003", Severity.HIGH,
         "argv[0] contains a path traversal segment ('..') or a "
         "null byte"),
    Rule("SR-004", Severity.MEDIUM,
         "an argv element contains a shell metacharacter or a "
         "cmd.exe %VAR% variable reference; harmless unless argv[0] "
         "is a batch file, but a signal upstream argv construction "
         "may be building from untrusted text"),
    Rule("SR-005", Severity.HIGH,
         "workdir is missing or is not an existing directory"),
    Rule("SR-006", Severity.INFO,
         "env is set to inherit the parent process environment; "
         "default is a minimal env for fail-closed hygiene"),
    Rule("SR-007", Severity.HIGH,
         "timeout_sec must be a positive finite number"),
    Rule("SR-008", Severity.HIGH,
         "max_output_bytes must be a positive integer"),
    Rule("SR-009", Severity.MEDIUM,
         "argv contains a null byte somewhere other than argv[0] "
         "(POSIX exec rejects it; signalled early)"),
    Rule("SR-010", Severity.MEDIUM,
         "argv[0] is an absolute path outside the working directory "
         "and only its basename is in allowed_commands"),
    Rule("SR-011", Severity.HIGH,
         "argv[0] is a Windows batch file and an argument contains a "
         "character that cmd.exe interprets; it could run a second "
         "command"),
    Rule("SR-012", Severity.MEDIUM,
         "argv[0] is a Windows batch file; Windows starts cmd.exe to "
         "run it"),
    Rule("SR-013", Severity.HIGH,
         "only the basename of argv[0] is in allowed_commands, and "
         "argv[0] is a relative path or names a file inside the "
         "working directory"),
    Rule("SR-014", Severity.INFO,
         "child processes of the subprocess were not contained in "
         "this run"),
    Rule("SR-015", Severity.INFO,
         "a path in allowed_commands names a file inside the working "
         "directory; whoever can write there can replace it"),
)


def _severity_of(rule_id: str) -> Severity:
    for r in ALL_RULES:
        if r.id == rule_id:
            return r.severity
    return Severity.INFO


def _finding(rule_id: str, message: str, where: str = "") -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=_severity_of(rule_id),
        message=message,
        where=where,
    )


def _basename_of(cmd: str) -> str:
    # os.path.basename handles '/' and '\\' on Windows.
    return os.path.basename(cmd)


def is_batch_file(path: str) -> bool:
    """True if Windows would hand ``path`` to cmd.exe. Windows ignores
    trailing dots and spaces in a file name."""
    return path.rstrip(". ").lower().endswith((".bat", ".cmd"))


def _is_path(cmd: str) -> bool:
    return (
        "/" in cmd or "\\" in cmd
        or (os.name == "nt" and bool(os.path.splitdrive(cmd)[0]))
    )


def _is_absolute(path: str) -> bool:
    if os.name == "nt":
        # Not os.path.isabs: before Python 3.13 it accepts '/x', which
        # still depends on the current drive.
        drive, rest = os.path.splitdrive(path)
        return bool(drive) and rest[:1] in ("/", "\\")
    return path.startswith("/")


def child_search_path(env: Optional[Mapping[str, str]]) -> str:
    """The directories in which a bare argv[0] is looked up, for a
    child that gets the environment ``env``."""
    path: Any = None
    for key, value in (env or {}).items():
        if key == "PATH" or (
            os.name == "nt" and isinstance(key, str)
            and key.upper() == "PATH"
        ):
            path = value
    if not isinstance(path, str):
        path = None  # a bad env is reported when the child is started
    if os.name == "nt":
        return os.pathsep.join([
            os.path.dirname(sys.executable or ""),
            path or "",
            os.environ.get("PATH", ""),
        ])
    return os.defpath if path is None else path


def resolve_argv0(
    cmd: str, workdir: str, search_path: str,
) -> Optional[str]:
    """Return the absolute path of the one file that ``run()`` starts
    for ``cmd``, or None if a bare name is not found.

    A path is taken from ``workdir`` and need not exist. A bare name
    is searched in the absolute entries of ``search_path``, never in
    the current directory.
    """
    if _is_path(cmd):
        path = cmd
        if not _is_absolute(cmd):
            try:
                path = os.path.join(os.getcwd(), workdir, cmd)
            except OSError:
                return None  # the current directory was deleted
            if os.name != "nt" and ".." not in path.split("/"):
                path = os.path.abspath(path)
        if os.name == "nt":
            # Windows normalises a path before it starts the file, so
            # 'x\t.cmd\.' is 'x\t.cmd'. Check and start that path.
            path = os.path.abspath(path)
        # Windows also finds 'x\tool.exe' under the name 'x\tool'.
        if (
            os.name == "nt" and not os.path.splitext(path)[1]
            and not os.path.isfile(path) and os.path.isfile(path + ".exe")
        ):
            path += ".exe"
        return path

    name = cmd
    if os.name == "nt" and not os.path.splitext(name)[1]:
        name += ".exe"
    for folder in search_path.split(os.pathsep):
        if not _is_absolute(folder):
            continue
        path = os.path.join(folder, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _real(path: str) -> str:
    try:
        return os.path.normcase(os.path.realpath(path))
    except (OSError, ValueError):
        return os.path.normcase(path)


def _is_inside(path: str, folder: str) -> bool:
    """True if the real path of ``path`` or of its parent folder lies
    under the real path of ``folder``. Folders are also compared by
    identity, because one folder can have several real paths on
    Windows (extended-length prefix, network share)."""
    top = _real(folder)
    for real in (_real(path), os.path.join(_real(os.path.dirname(path)), "x")):
        parent = os.path.dirname(real)
        while True:
            if parent == top:
                return True
            try:
                if os.path.samefile(parent, folder):
                    return True
            except (OSError, ValueError):
                pass
            if parent == os.path.dirname(parent):
                break
            parent = os.path.dirname(parent)
    return False


def _normalise_allowlist(
    allowed: Sequence[str], workdir: str,
) -> Tuple[set, Dict[str, str]]:
    """Return (basenames, paths) from the allowlist.

    An entry with a path separator is a path entry, taken from the
    working directory if it is relative; ``paths`` maps its real path
    to the entry. Any other entry is a basename match key.
    """
    basenames: set = set()
    paths: Dict[str, str] = {}
    for a in allowed:
        if not isinstance(a, str) or not a:
            continue
        has_sep = ("/" in a) or ("\\" in a)
        if has_sep:
            paths[_real(resolve_argv0(a, workdir, "") or a)] = a
        else:
            basenames.add(a)
    return basenames, paths


def shape_check(
    argv: Any,
    allowed_commands: Sequence[str],
    workdir: Optional[str],
    timeout_sec: Any,
    max_output_bytes: Any,
    env_passthrough: bool,
    platform: Optional[str] = None,
    search_path: Optional[str] = None,
) -> ScanResult:
    """Run every static invariant against the given shape; return a
    ScanResult. Any HIGH finding yields verdict ``unhealthy``;
    MEDIUM-only yields ``needs-attention``; else ``healthy``.

    ``platform`` (default ``os.name``) selects whether the batch-file
    rules apply. ``search_path`` is where a bare argv[0] is looked up;
    the default is the one of a child without a PATH.
    """
    return check_and_resolve(
        argv, allowed_commands, workdir, timeout_sec, max_output_bytes,
        env_passthrough, platform, search_path,
    )[0]


def check_and_resolve(
    argv: Any,
    allowed_commands: Sequence[str],
    workdir: Optional[str],
    timeout_sec: Any,
    max_output_bytes: Any,
    env_passthrough: bool,
    platform: Optional[str] = None,
    search_path: Optional[str] = None,
) -> Tuple[ScanResult, Optional[str]]:
    """``shape_check``, plus the absolute path of the file that was
    checked, so that ``run()`` starts that file and no other."""
    if platform is None:
        platform = os.name
    if search_path is None:
        search_path = child_search_path(None)
    findings: List[Finding] = []

    # SR-001: argv must be a list / tuple of str
    if isinstance(argv, str) or isinstance(argv, bytes):
        findings.append(_finding(
            "SR-001",
            "argv is a " + type(argv).__name__
            + "; saferun requires a list / tuple of strings",
            where="argv",
        ))
        # Can't check further without an iterable of strings.
        return _finalise(findings), None

    try:
        arglist = list(argv)
    except TypeError:
        findings.append(_finding(
            "SR-001",
            "argv is not iterable; a list / tuple of strings is required",
            where="argv",
        ))
        return _finalise(findings), None

    if not arglist:
        findings.append(_finding(
            "SR-001",
            "argv is empty; argv[0] is required",
            where="argv",
        ))
        return _finalise(findings), None

    for i, a in enumerate(arglist):
        if not isinstance(a, str):
            findings.append(_finding(
                "SR-001",
                "argv[" + str(i) + "] is "
                + type(a).__name__ + "; strings required",
                where="argv[" + str(i) + "]",
            ))

    if any(f.rule_id == "SR-001" for f in findings):
        return _finalise(findings), None

    cmd0 = arglist[0]
    base0 = _basename_of(cmd0)
    # SR-005 reports a workdir that is not a string.
    wd = workdir if isinstance(workdir, str) else "."
    base_set, path_entries = _normalise_allowlist(
        allowed_commands or (), wd,
    )
    target = resolve_argv0(cmd0, wd, search_path)

    # SR-003: traversal / null bytes in argv[0].
    # Both '/' and '\\' are valid path separators on Windows, and
    # subprocess resolution honours either, so a mixed path like
    # 'x/..\\y' must be caught the same as 'x/../y' or 'x\\..\\y'.
    # Splitting on each separator independently misses the mixed
    # shape because '..' never ends up as a lone list element on
    # either split; normalise '\\' to '/' before the component
    # check so a single split sees both separator styles at once.
    cmd0_norm = cmd0.replace("\\", "/")
    if ".." in cmd0_norm.split("/") or "\x00" in cmd0:
        findings.append(_finding(
            "SR-003",
            "argv[0] contains a traversal segment or null byte",
            where="argv[0]",
        ))

    # SR-002: allowlist membership
    by_path = target is not None and _real(target) in path_entries
    by_name = base0 in base_set
    if not by_path and not by_name:
        findings.append(_finding(
            "SR-002",
            "argv[0] basename '" + base0 + "' is not in the allowlist "
            "(allowed basenames: " + ",".join(sorted(base_set)) + ")",
            where="argv[0]",
        ))

    # SR-013 / SR-010: only the basename matched
    if by_name and not by_path:
        if _is_path(cmd0) and not _is_absolute(cmd0):
            findings.append(_finding(
                "SR-013",
                "argv[0] is relative path '" + cmd0
                + "'; only its basename is in the allowlist",
                where="argv[0]",
            ))
        elif target is not None and _is_inside(target, wd):
            findings.append(_finding(
                "SR-013",
                "argv[0] names '" + target + "' inside the working "
                "directory; only its basename is in the allowlist",
                where="argv[0]",
            ))
        elif _is_path(cmd0):
            findings.append(_finding(
                "SR-010",
                "argv[0] is absolute path '" + cmd0
                + "' but only its basename is in the allowlist",
                where="argv[0]",
            ))

    # SR-015: replaceable path entries (informational)
    for real, entry in path_entries.items():
        if _is_inside(real, wd):
            findings.append(_finding(
                "SR-015",
                "allowed path '" + entry + "' is inside the working "
                "directory; whoever can write there can replace it",
                where="allowed_commands",
            ))

    # SR-011 / SR-012: Windows runs a batch file through cmd.exe
    if platform == "nt" and (
        is_batch_file(cmd0) or is_batch_file(target or "")
    ):
        unsafe = [
            i for i, a in enumerate(arglist[1:], start=1)
            if any(c in _BATCH_UNSAFE or c < " " for c in a)
        ]
        # The path itself is quoted for cmd.exe, but it expands
        # variables inside quotes too and would run another file.
        if any(c in "%!" for c in target or cmd0):
            unsafe.insert(0, 0)
        for i in unsafe:
            findings.append(_finding(
                "SR-011",
                "argv[" + str(i) + "] contains a character that cmd.exe "
                "interprets, and argv[0] is a batch file",
                where="argv[" + str(i) + "]",
            ))
        if not unsafe:
            findings.append(_finding(
                "SR-012",
                "argv[0] is a batch file; Windows starts cmd.exe to run it",
                where="argv[0]",
            ))

    # SR-009: null bytes anywhere else in argv
    for i, a in enumerate(arglist[1:], start=1):
        if "\x00" in a:
            findings.append(_finding(
                "SR-009",
                "argv[" + str(i) + "] contains a null byte",
                where="argv[" + str(i) + "]",
            ))

    # SR-004: shell metachars or cmd.exe %VAR% in argv (informational).
    # A single finding per element; char-set hit takes precedence over
    # the pattern hit so the message cites the stronger signal when
    # both are present ('$' is a bash operator regardless of OS; a
    # %VAR% match alongside it still means the element would substitute
    # under shell=True on either platform).
    for i, a in enumerate(arglist):
        if any((c in _SHELL_METACHARS) for c in a):
            findings.append(_finding(
                "SR-004",
                "argv[" + str(i)
                + "] contains a shell metacharacter; harmless unless "
                "argv[0] is a batch file, flagged for upstream review",
                where="argv[" + str(i) + "]",
            ))
        elif _CMD_VARSUB_RE.search(a):
            findings.append(_finding(
                "SR-004",
                "argv[" + str(i)
                + "] contains a cmd.exe variable reference (%VAR%); "
                "harmless unless argv[0] is a batch file, flagged for "
                "upstream review",
                where="argv[" + str(i) + "]",
            ))

    # SR-005: workdir
    if workdir is None or not isinstance(workdir, str):
        findings.append(_finding(
            "SR-005",
            "workdir is required and must be a string path",
            where="workdir",
        ))
    else:
        if not os.path.isdir(workdir):
            findings.append(_finding(
                "SR-005",
                "workdir '" + workdir + "' is not an existing directory",
                where="workdir",
            ))

    # SR-007: timeout_sec
    if not isinstance(timeout_sec, (int, float)) or isinstance(timeout_sec, bool):
        findings.append(_finding(
            "SR-007",
            "timeout_sec must be a number, got " + type(timeout_sec).__name__,
            where="timeout_sec",
        ))
    else:
        import math
        if (
            not math.isfinite(timeout_sec)
            or timeout_sec <= 0
        ):
            findings.append(_finding(
                "SR-007",
                "timeout_sec must be a positive finite number",
                where="timeout_sec",
            ))

    # SR-008: max_output_bytes
    if (
        not isinstance(max_output_bytes, int)
        or isinstance(max_output_bytes, bool)
        or max_output_bytes <= 0
    ):
        findings.append(_finding(
            "SR-008",
            "max_output_bytes must be a positive int",
            where="max_output_bytes",
        ))

    # SR-006: env passthrough (informational)
    if env_passthrough:
        findings.append(_finding(
            "SR-006",
            "env_passthrough=True; the subprocess inherits the parent "
            "environment including any secret-shaped variables",
            where="env",
        ))

    return _finalise(findings), target


def _finalise(findings: List[Finding]) -> ScanResult:
    verdict = Verdict.HEALTHY
    for f in findings:
        if f.severity == Severity.HIGH:
            verdict = Verdict.UNHEALTHY
            break
        if f.severity == Severity.MEDIUM and verdict == Verdict.HEALTHY:
            verdict = Verdict.NEEDS_ATTENTION
    return ScanResult(findings=tuple(findings), verdict=verdict)
