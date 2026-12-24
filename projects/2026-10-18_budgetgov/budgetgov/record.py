"""Append-only record of what the governor did.

The record is a JSONL file. Each line is one entry: seq, timestamp,
kind, a payload, and the id of the session that wrote it. ``seq``
counts from 1 within a session. Only four kinds are written:

- ``opened``       the session started
- ``reservation``  a call was reserved (and allowed to proceed)
- ``refused``      a reservation was refused by a cap
- ``closed``       the session closed cleanly, or was sealed by a cap

A single writer appends per session. Several sessions, also in several
processes, may append to one file: each line is written under a lock on
``<record>.lock``. Readers may ``load_record`` and
``verify_record`` at any point - the record is append-only JSONL and
makes no cryptographic claim; a separate hash-chained audit (e.g. a
governance-lab-style ledger) is a composable choice, not a dependency.

NaN and the infinities are not JSON. They are written as ``null``, and
``non_finite`` in the payload lists where they stood.

The point of the record here is not forensic integrity. It is
*explainability*: when the governor refused a call, which cap, with
what reservation, against what counter.
"""

from __future__ import annotations

import io
import json
import math
import os
import pathlib
import threading
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import _jsonguard
from ._lock import FileLock
from .types import Finding, RecordEntry, ScanResult, Severity, Verdict


_VALID_KINDS = frozenset({"opened", "reservation", "refused", "closed"})

# Seconds to wait for other writers of the same file.
_LOCK_TIMEOUT = 10.0


def _json_safe(value: Any, where: str, non_finite: List[str]) -> Any:
    """Copy ``value`` with null for NaN and the infinities, and append
    the place of each one to ``non_finite``."""
    if isinstance(value, float) and not math.isfinite(value):
        non_finite.append(where)
        return None
    if isinstance(value, dict):
        prefix = where + "." if where else ""
        return {
            k: _json_safe(v, prefix + str(k), non_finite)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _json_safe(v, where + "[" + str(i) + "]", non_finite)
            for i, v in enumerate(value)
        ]
    return value


class _RecordWriter:
    """Serialised single-writer appender for a record file.

    This is private - callers reach it only through Governor. The
    writer is reentrant-locked so two threads in the same session
    cannot interleave a line, and it ``flush``es after each write so a
    crash leaves a well-formed partial file (one line, possibly, if
    the OS wrote some bytes and not others; verify flags that).
    """

    def __init__(self, path: Optional[str]) -> None:
        # Made absolute once, so that the lock stays next to the record
        # when the program changes its working directory. absolute()
        # keeps "..", which abspath() would resolve past a symlink.
        self._path = (
            None if path is None
            else str(pathlib.Path(os.fsdecode(path)).absolute())
        )
        self._session = uuid.uuid4().hex
        self._seq = 0
        self._lock = threading.RLock()
        self._fh: Optional[io.TextIOBase] = None

    def _ensure_open(self) -> None:
        if self._path is None:
            return
        if self._fh is None:
            d = os.path.dirname(self._path)
            if d:
                os.makedirs(d, exist_ok=True)
            self._fh = open(self._path, "a", encoding="utf-8")

    def write(self, kind: str, payload: Dict[str, Any]) -> RecordEntry:
        if kind not in _VALID_KINDS:
            raise ValueError("unknown record kind: " + str(kind))
        with self._lock:
            non_finite: List[str] = []
            safe = _json_safe(payload, "", non_finite)
            if non_finite:
                safe["non_finite"] = non_finite
            entry = RecordEntry(
                seq=self._seq + 1, ts=time.time(), kind=kind, payload=safe,
                session=self._session,
            )
            if self._path is not None:
                line = json.dumps(
                    entry.to_json(), sort_keys=True, allow_nan=False,
                ) + "\n"
                self._ensure_open()
                assert self._fh is not None
                with FileLock(self._path, _LOCK_TIMEOUT):
                    # Count the line under the lock but before the
                    # write: a lock that cannot be had leaves no gap,
                    # and a line that could not be flushed keeps its
                    # number, because the file object still holds it
                    # and writes it together with the next line.
                    self._seq = entry.seq
                    self._fh.write(line)
                    self._fh.flush()
            else:
                self._seq = entry.seq
            return entry

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.close()
                finally:
                    self._fh = None


def load_record(path: str) -> List[RecordEntry]:
    """Read a JSONL record file into entries.

    Lines that fail to parse are not silently dropped - they raise
    ValueError at the offending line number so the caller cannot
    confuse 'empty' with 'corrupt'. verify_record is the diagnostic
    front door; load_record is strict. The tokens NaN, Infinity and
    -Infinity are read as numbers, because files written by 0.1.x may
    hold them; verify_record reports them. A line nested more than
    256 levels deep fails to parse, on every Python version.
    """
    return _read_record(path)[0]


def _read_record(
    path: str,
) -> Tuple[List[RecordEntry], List[Tuple[int, str]]]:
    """Return the entries, and the line number and spelling of every
    token that is not JSON but that Python's parser accepts."""
    out: List[RecordEntry] = []
    constants: List[Tuple[int, str]] = []
    lineno = 0

    def constant(token: str) -> float:
        constants.append((lineno, token))
        return float(token)

    with open(path, "r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                obj = _jsonguard.loads(s, parse_constant=constant)
            except RecursionError:
                raise ValueError(
                    "record line " + str(lineno) + " is nested too deeply"
                )
            except ValueError as e:
                raise ValueError(
                    "record line " + str(lineno) + " is not JSON: " + str(e)
                )
            if not isinstance(obj, dict):
                raise ValueError(
                    "record line " + str(lineno) + " is not an object"
                )
            for key in ("seq", "ts", "kind", "payload"):
                if key not in obj:
                    raise ValueError(
                        "record line " + str(lineno) + " missing " + key
                    )
            if not isinstance(obj["seq"], int):
                raise ValueError(
                    "record line " + str(lineno) + " seq is not int"
                )
            ts = obj["ts"]
            if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                raise ValueError(
                    "record line " + str(lineno) + " ts is not a number"
                )
            try:
                ts = float(ts)
            except OverflowError:
                raise ValueError(
                    "record line " + str(lineno) + " ts is out of range"
                )
            if not isinstance(obj["payload"], dict):
                raise ValueError(
                    "record line " + str(lineno) + " payload is not object"
                )
            session = obj.get("session", "")
            if not isinstance(session, str):
                raise ValueError(
                    "record line " + str(lineno) + " session is not a string"
                )
            try:
                kind = str(obj["kind"])
            except RecursionError:  # the parser may accept more than str()
                raise ValueError(
                    "record line " + str(lineno) + " is nested too deeply"
                )
            out.append(
                RecordEntry(
                    seq=obj["seq"],
                    ts=ts,
                    kind=kind,
                    payload=obj["payload"],
                    session=session,
                )
            )
    return out, constants


def _by_session(entries: Iterable[RecordEntry]) -> List[List[RecordEntry]]:
    """Group the entries by session, in order of first appearance.

    Lines without a session id come from 0.1.x. Among them, an
    ``opened`` line with seq 1 starts the next session.
    """
    groups: List[List[RecordEntry]] = []
    by_id: Dict[str, List[RecordEntry]] = {}
    for e in entries:
        group = by_id.get(e.session)
        if group is None or (
            not e.session and e.kind == "opened" and e.seq == 1
        ):
            group = by_id[e.session] = []
            groups.append(group)
        group.append(e)
    return groups


def verify_record(path: str) -> ScanResult:
    """Non-cryptographic structural verify.

    Flags: unparseable lines (via load_record raising); the tokens NaN
    and Infinity; seq gaps and non-monotonic seq numbers within a
    session; a session that opened but never closed; unknown kinds. A
    refused line is normal and does not fire.
    """
    findings: List[Finding] = []
    try:
        entries, constants = _read_record(path)
    except (OSError, ValueError) as e:
        findings.append(
            Finding(
                rule_id="BGR-001",
                severity=Severity.HIGH,
                message="record is unreadable or malformed: " + str(e),
                where=path,
            )
        )
        return ScanResult(tuple(findings), Verdict.UNHEALTHY)

    if not entries:
        findings.append(
            Finding(
                rule_id="BGR-002",
                severity=Severity.MEDIUM,
                message="record is empty",
                where=path,
            )
        )
        return ScanResult(tuple(findings), Verdict.NEEDS_ATTENTION)

    if constants:
        lineno, token = constants[0]
        findings.append(
            Finding(
                rule_id="BGR-007",
                severity=Severity.HIGH,
                message=(
                    "line " + str(lineno) + " contains " + token
                    + ", which is not JSON (lines affected: "
                    + str(len({n for n, _ in constants})) + ")"
                ),
                where=path,
            )
        )

    groups = _by_session(entries)
    for number, group in enumerate(groups, start=1):
        name = "session " + str(number) + " of " + str(len(groups)) + ": "

        expected = 1
        for e in group:
            if e.seq != expected:
                findings.append(
                    Finding(
                        rule_id="BGR-003",
                        severity=Severity.HIGH,
                        message=(
                            name + "seq gap or disorder: expected "
                            + str(expected) + " got " + str(e.seq)
                        ),
                        where=path,
                    )
                )
                break
            expected += 1
            if e.kind not in _VALID_KINDS:
                findings.append(
                    Finding(
                        rule_id="BGR-004",
                        severity=Severity.MEDIUM,
                        message="unknown record kind: " + str(e.kind),
                        where=path,
                    )
                )

        opens = sum(1 for e in group if e.kind == "opened")
        closes = sum(1 for e in group if e.kind == "closed")
        if opens == 0:
            findings.append(
                Finding(
                    rule_id="BGR-005",
                    severity=Severity.MEDIUM,
                    message=name + "no opened entry",
                    where=path,
                )
            )
        if closes < opens:
            findings.append(
                Finding(
                    rule_id="BGR-006",
                    severity=Severity.MEDIUM,
                    message=(
                        name + "opened but never closed ("
                        + str(opens) + " opened, " + str(closes) + " closed)"
                    ),
                    where=path,
                )
            )

    verdict = Verdict.HEALTHY
    for f in findings:
        if f.severity == Severity.HIGH:
            verdict = Verdict.UNHEALTHY
            break
        if f.severity == Severity.MEDIUM and verdict == Verdict.HEALTHY:
            verdict = Verdict.NEEDS_ATTENTION

    return ScanResult(tuple(findings), verdict)


# The verify-side rule registry; the governor-side exceptions are not
# rules in this sense. Shared-contract tests reach this through
# ``budgetgov.ALL_RULES``.
_RULES: Tuple = (
    (
        "BGR-001", Severity.HIGH,
        "record is unreadable or malformed",
    ),
    (
        "BGR-002", Severity.MEDIUM,
        "record is empty",
    ),
    (
        "BGR-003", Severity.HIGH,
        "seq numbers within a session are not a monotonic 1..N sequence",
    ),
    (
        "BGR-004", Severity.MEDIUM,
        "unknown record kind",
    ),
    (
        "BGR-005", Severity.MEDIUM,
        "a session has no opened entry",
    ),
    (
        "BGR-006", Severity.MEDIUM,
        "a session was opened but never closed",
    ),
    (
        "BGR-007", Severity.HIGH,
        "a line contains NaN, Infinity or -Infinity, which is not JSON",
    ),
)


def _as_rule_tuple() -> Tuple:
    from .types import Rule
    return tuple(Rule(id=rid, severity=sev, summary=sm) for rid, sev, sm in _RULES)


ALL_RULES = _as_rule_tuple()
