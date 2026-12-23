"""The ActionLog: append-only hash-chained action audit.

Public contract:

- ``log.append(action, payload)``                add one record to
                                                 the chain; writes
                                                 are atomic per line
                                                 and the hash chain is
                                                 updated transactionally
- ``log.close()``                                flush and close
- ``log.read()`` / ``log.records()``             iterate all records
- ``log.verify()``                               return VerifyResult
- ``log.head``                                   current self_hash /
                                                 seq, or None if empty
- ``log.head_token()``                           the same as one string
                                                 to keep elsewhere
- ``ActionLog.recover(path)``                    repair what a crash
                                                 during an append left

Design points worth stating up front:

- SHA-256 of a canonical-JSON serialisation. ``json.dumps(..., sort_keys=True, separators=(',', ':'), ensure_ascii=True)``. Non-ASCII in payload values is escaped so a byte-wise re-hash is stable across platforms.

- The record is JSON-serialised twice: once WITHOUT self_hash to compute self_hash, and once WITH self_hash to persist. The verifier reads the persisted form, pops self_hash, re-serialises, re-hashes, compares.

- Appends hold a threading.Lock and an advisory lock on ``<path>.lock``; concurrent appenders are serialised, in one process or in several.

- Before an object writes to a file, it verifies what it has not verified yet: the whole file the first time, later only what other writers added. A damaged or shortened log is refused, so an append never covers up a deletion.

- The .head sidecar (``<path>.head``) stores the last self_hash + seq and is rewritten after every successful append. verify() reads the sidecar and treats disagreement with the chain tail as AL-004. The sidecar is not secret: whoever shortens the log can rewrite it to match. Only a copy of the head that is kept elsewhere shows that; see ``head_token()``.

- No crypto beyond SHA-256. No signatures. ``actionlog`` makes tampering VISIBLE; it does not make tampering IMPOSSIBLE. A caller who needs non-repudiation chains an ``actionlog`` under a signing layer.

- ``path=None`` opens an in-memory log, useful for tests and for callers who want the hash-chain shape without the filesystem.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ._lock import FileLock
from .rules import rule_for
from .types import (
    GENESIS_PREV,
    Finding,
    LogClosed,
    LogError,
    LogIntegrityError,
    LogLockTimeout,
    Record,
    Recovery,
    ScanResult,
    Severity,
    TamperKind,
    Verdict,
    VerifyResult,
)


_REQUIRED_FIELDS = ("seq", "ts", "action", "payload", "prev_hash", "self_hash")

# How deep Python itself can go depends on its version and on the system.
# With a number of our own a log gets the same answer everywhere.
MAX_DEPTH = 500                         # of a payload; a record is one deeper
_STRING_OR_BRACKET = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?|[\[\]{}]', re.S)


def _canonical_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now_iso() -> str:
    # UTC, second resolution, suffixed Z. Avoid timezone-aware
    # datetime pretty-print differences across platforms.
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_deeper(text: str, limit: int) -> bool:
    """Do more than ``limit`` brackets of this JSON text stand open at once?"""
    if text.count("{") + text.count("[") <= limit:
        return False
    depth = 0
    for m in _STRING_OR_BRACKET.finditer(text):
        depth += {"{": 1, "[": 1, "}": -1, "]": -1}.get(m.group(), 0)
        if depth > limit:
            return True
    return False


def _normalise_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    # The payload is replaced by what a reader of the log will see.
    # json.dumps turns number keys into strings, but sorts them as
    # numbers first; hashing the caller's own dict would therefore give
    # a hash that no reader can reproduce. The copy also cuts every tie
    # to objects that the caller may change later.
    #
    # allow_nan=False enforces RFC 8259 strict JSON at append time:
    # Python's json.dumps defaults to writing NaN / Infinity / -Infinity
    # as the bare tokens NaN, Infinity, -Infinity, which strict parsers
    # (jq default, serde_json default, Go encoding/json decoding to
    # float) refuse. The README promises a byte-wise re-hash stable
    # across platforms; a line a strict reader cannot parse breaks that
    # promise. Rejecting non-finite floats at the writer is cheap and
    # closes the hole once.
    try:
        text = json.dumps(
            payload, sort_keys=True, ensure_ascii=True, allow_nan=False
        )
        if not _is_deeper(text, MAX_DEPTH):
            return json.loads(text)
    except (TypeError, ValueError, RecursionError) as e:
        raise LogError(
            "payload must be JSON-serialisable: " + str(e)
        )
    raise LogError(
        "payload is nested more than " + str(MAX_DEPTH) + " levels deep"
    )


class ActionLog:
    """Open or create a hash-chained append-only log.

    ``path=None`` keeps the log in memory. ``path='-'`` is treated
    as in-memory for CLI convenience.

    A new file is created on first append if it does not exist.
    Opening an existing file loads the last self_hash + seq from the
    file tail. It never raises for a damaged file, so that ``verify``
    and ``records`` can still be used on it.

    The check comes before the first append: it verifies the whole
    chain, and any finding other than AL-013 raises LogIntegrityError
    and leaves the file as it is, so a caller can decide whether to
    snapshot, recover or start a new log. Later appends verify only
    what other writers have added since. A file that has become shorter,
    or that disagrees with its sidecar, is refused as well.

    ``lock_timeout`` is how many seconds an append waits for another
    writer before it raises LogLockTimeout.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        *,
        clock=_now_iso,
        lock_timeout: float = 10.0,
    ) -> None:
        self._path = None if path in (None, "-", "") else path
        self._clock = clock
        self._lock_timeout = lock_timeout
        self._lock = threading.Lock()
        self._mem: List[bytes] = []  # stored lines, as in a file
        self._head: Optional[Tuple[int, str]] = None  # (seq, self_hash)
        # File size up to which this object has verified the chain.
        self._size = 0
        # Identity of the sidecar this object wrote last.
        self._head_stamp: Optional[Tuple[int, int, int]] = None
        self._closed = False

        if self._path is not None and os.path.exists(self._path):
            self._load_existing()

    # ---- public API ----

    @property
    def path(self) -> Optional[str]:
        return self._path

    @property
    def head(self) -> Optional[Tuple[int, str]]:
        return self._head

    @property
    def closed(self) -> bool:
        return self._closed

    def __len__(self) -> int:
        if self._path is None:
            return len(self._mem)
        if self._head is None:
            return 0
        return self._head[0] + 1

    def head_token(self) -> Optional[str]:
        """``seq:hash`` of the newest record, or None if empty.

        Keep it where the writer of the log cannot change it and pass
        it to ``verify(expected_head=...)`` later.
        """
        return None if self._head is None else _token(*self._head)

    def append(
        self,
        action: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        ts: Optional[str] = None,
    ) -> Record:
        """Append one record to the chain. Returns the Record.

        Raises LogIntegrityError if the file is damaged or was
        shortened, and LogLockTimeout if another writer holds it.
        """
        if self._closed:
            raise LogClosed("log is closed")
        if not isinstance(action, str):
            raise LogError("action must be a string")
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise LogError("payload must be a dict")
        if ts is not None and not isinstance(ts, str):
            raise LogError("ts must be a string")
        payload = _normalise_payload(payload)

        with self._writing():
            if self._path is not None:
                self._check_before_append()
            return self._append_locked(action, payload, ts)

    @classmethod
    def recover(
        cls,
        path: str,
        *,
        clock=_now_iso,
        lock_timeout: float = 10.0,
    ) -> Recovery:
        """Repair what a crash in the middle of an append left behind.

        Acts only if every finding is AL-005 or AL-013; otherwise it
        raises LogIntegrityError and leaves the file as it is. A
        half-written last line is removed, and a ``log.recovered``
        record keeps its length and SHA-256. Safe to call at every
        start.
        """
        log = cls(path, clock=clock, lock_timeout=lock_timeout)
        if log._path is None:
            raise LogError("recover needs the path of a log file")
        with log._writing():
            walk, result = log._inspect()
            _refuse_unless(
                result, TamperKind.TRAILING_GARBAGE, TamperKind.HEAD_LAGGING,
            )
            fragment = walk.fragment
            action = "none"
            if fragment:
                action = "fragment-removed"
                with open(log._path, "r+b") as f:
                    f.truncate(walk.size - len(fragment))
                    _flush(f)
                walk.size -= len(fragment)
            elif walk.lagging:
                action = "head-advanced"
            elif walk.unterminated:
                action = "newline-added"
            log._adopt(walk)
            if not fragment:
                return Recovery(action, 0, "")
            dropped = Recovery(action, len(fragment), _sha256_hex(fragment))
            log._append_locked("log.recovered", {
                "dropped_bytes": dropped.dropped_bytes,
                "dropped_sha256": dropped.dropped_sha256,
            }, None)
            return dropped

    def records(self) -> Iterator[Record]:
        """Iterate the chain's current contents.

        Raises LogError with the line number at the first damaged line.
        """
        for number, record in self._numbered_records():
            if record is None:
                raise LogError("line " + str(number) + " is damaged")
            yield record

    def read(self) -> List[Record]:
        return list(self.records())

    def verify(
        self,
        *,
        require_head: bool = False,
        expected_head: Optional[str] = None,
    ) -> VerifyResult:
        """Walk the chain and report every finding up to the first HIGH.

        ``require_head`` makes a missing sidecar a HIGH finding.
        ``expected_head`` is an earlier ``head_token()``, or only its
        hash; the log must still contain that record.
        """
        return self._inspect(require_head, expected_head)[1]

    def close(self) -> None:
        self._closed = True

    # ---- internals ----

    @contextlib.contextmanager
    def _writing(self) -> Iterator[None]:
        """Hold the thread lock and, for a file, the lock file."""
        with self._lock:
            if self._path is None:
                yield
                return
            lock = FileLock(self._path, self._lock_timeout)
            try:
                lock.acquire()
            except TimeoutError as e:
                raise LogLockTimeout(str(e))
            try:
                yield
            finally:
                lock.release()

    def _append_locked(
        self, action: str, payload: Dict[str, Any], ts: Optional[str],
    ) -> Record:
        if self._head is None:
            seq = 0
            prev_hash = GENESIS_PREV
        else:
            seq = self._head[0] + 1
            prev_hash = self._head[1]

        ts_str = ts if ts is not None else self._clock()
        if not isinstance(ts_str, str):
            raise LogError("ts must be a string")
        record = {
            "seq": seq,
            "ts": ts_str,
            "action": action,
            "payload": payload,
            "prev_hash": prev_hash,
        }
        self_hash = _sha256_hex(_canonical_bytes(record))
        record["self_hash"] = self_hash
        line = _canonical_bytes(record) + b"\n"

        if self._path is None:
            self._mem.append(line)
        else:
            if seq == 0:
                # Without this, a crash between the first record and
                # its sidecar would look like a deleted sidecar.
                self._write_head(-1, GENESIS_PREV)
            self._write_bytes(line)
            self._write_head(seq, self_hash)
            self._size += len(line)

        self._head = (seq, self_hash)

        return Record(
            seq=seq,
            ts=ts_str,
            action=action,
            payload=payload,
            prev_hash=prev_hash,
            self_hash=self_hash,
        )

    def _write_bytes(self, data: bytes) -> None:
        # One write per line, then flush+fsync. A crash can still leave
        # half a line, which verify() reports and recover() removes.
        with open(self._path, "ab") as f:
            f.write(data)
            _flush(f)

    def _write_head(self, seq: int, self_hash: str) -> None:
        head_path = self._path + ".head"
        payload = {"seq": seq, "self_hash": self_hash}
        tmp = head_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(_canonical_bytes(payload))
            _flush(f)
        os.replace(tmp, head_path)
        self._head_stamp = _stamp(head_path)

    def _read_head(self) -> Tuple[bool, Optional[Tuple[int, str]]]:
        """Return (sidecar exists, its (seq, self_hash) if readable)."""
        try:
            with open(self._path + ".head", "rb") as f:
                head = _parse_line(f.read())
        except FileNotFoundError:
            return False, None
        except (OSError, ValueError):
            return True, None
        seq = head.get("seq")
        self_hash = head.get("self_hash")
        if not _is_int(seq) or not isinstance(self_hash, str):
            return True, None
        return True, (seq, self_hash)

    def _read_raw(self) -> bytes:
        if self._path is None:
            return b"".join(self._mem)
        try:
            with open(self._path, "rb") as f:
                return f.read()
        except FileNotFoundError:
            return b""

    def _numbered_records(self) -> Iterator[Tuple[int, Optional[Record]]]:
        """Yield (line number, Record), or None for a damaged line.
        Empty lines hold nothing and are skipped."""
        for number, line, complete in _split_lines(self._read_raw()):
            if complete and not line:
                continue
            try:
                record = _record_from_dict(_parse_line(line))
            except ValueError:
                record = None
            yield number, record

    def _inspect(
        self,
        require_head: bool = False,
        expected_head: Optional[str] = None,
    ) -> Tuple["_Walk", VerifyResult]:
        """Judge the whole log, its sidecar and the given anchor."""
        walk = _Walk(expected_head=expected_head)
        raw = self._read_raw()
        # Read the sidecar right after the log, not after the walk: a
        # writer may go on while a long chain is being checked.
        head = self._read_head() if self._path is not None else None
        walk.feed(raw)
        if not walk.ended:
            if head is not None:
                walk.compare_head(*head)
            walk.compare_anchor()
        return walk, walk.result(require_head)

    def _new_part(self) -> Optional["_Walk"]:
        """Judge only what was added since this object last looked.

        Returns None if this object has not looked yet or if anything
        is out of order; then the whole file has to be judged.
        """
        if self._head is None or not self._size:
            return None
        walk = _Walk(*self._head, size=self._size)
        # The usual case, one writer: nothing changed since its last
        # append. Asking for size and time is much cheaper than opening
        # both files, which a virus scanner may turn into a full scan.
        log_stamp = _stamp(self._path)
        if (
            log_stamp is not None
            and log_stamp[1] == self._size
            and self._head_stamp is not None
            and self._head_stamp == _stamp(self._path + ".head")
        ):
            return walk
        try:
            with open(self._path, "rb") as f:
                f.seek(self._size - 1)
                raw = f.read()
        except FileNotFoundError:
            return None
        if raw[:1] != b"\n":
            return None  # shorter than before, or rewritten
        walk.feed(raw[1:])
        if not walk.ended:
            walk.compare_head(*self._read_head())
        if any(b[0] != TamperKind.HEAD_LAGGING for b in walk.breaks):
            return None
        return walk

    def _check_before_append(self) -> None:
        walk = self._new_part()
        if walk is None:
            # The head this object knows must still be in the file, or
            # records have been removed since it was opened.
            walk, result = self._inspect(expected_head=self.head_token())
            _refuse_unless(result, TamperKind.HEAD_LAGGING)
        self._adopt(walk)

    def _adopt(self, walk: "_Walk") -> None:
        """Finish an interrupted append, then go on from this state.

        The sidecar is advanced here and not only by the next append:
        a second crash would otherwise leave it two records behind.
        """
        if walk.unterminated:
            self._write_bytes(b"\n")
            walk.size += 1
        if walk.lagging:
            self._write_head(walk.seq, walk.self_hash)
        self._head = (
            (walk.seq, walk.self_hash) if walk.seq >= 0 else None
        )
        self._size = walk.size

    def _load_existing(self) -> None:
        # Scan to the end to populate self._head; validation of the
        # chain is a concern of verify() and of the first append. Lines
        # that cannot be read as a record are skipped here.
        for _number, record in self._numbered_records():
            if record is not None:
                self._head = (record.seq, record.self_hash)


def _flush(f) -> None:
    f.flush()
    try:
        os.fsync(f.fileno())
    except OSError:
        # fsync is best-effort on some filesystems; append
        # correctness does not depend on it.
        pass


def _stamp(path: str) -> Optional[Tuple[int, int, int]]:
    """Identity, size and time of a file; None if it is not there."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


def _token(seq: int, self_hash: str) -> str:
    return str(seq) + ":" + self_hash


def _is_int(value: Any) -> bool:
    # bool is a subclass of int, but true is not a sequence number.
    return isinstance(value, int) and not isinstance(value, bool)


def _split_lines(raw: bytes) -> Iterator[Tuple[int, bytes, bool]]:
    """Yield (line number, line, whether a newline ends it).

    One carriage return before the newline is dropped: a copy with
    Windows line endings is not tampering.
    """
    parts = raw.split(b"\n")
    last = len(parts)
    for number, line in enumerate(parts, 1):
        if number == last and not line:
            return
        if line.endswith(b"\r"):
            line = line[:-1]
        yield number, line, number < last


def _parse_line(line: bytes) -> Dict[str, Any]:
    """Return the JSON object on a line, or raise ValueError."""
    try:
        text = line.decode("utf-8")
        if _is_deeper(text, MAX_DEPTH + 1):
            raise RecursionError
        d = json.loads(text)
    except UnicodeDecodeError:
        raise ValueError("invalid UTF-8")
    except RecursionError:
        raise ValueError("JSON nested too deeply")
    except ValueError:
        raise ValueError("malformed JSON")
    if not isinstance(d, dict):
        raise ValueError("no JSON object")
    return d


def _field_problem(d: Dict[str, Any]) -> Optional[str]:
    for name in _REQUIRED_FIELDS:
        if name not in d:
            return "record missing required field: " + name
    if not _is_int(d["seq"]):
        return "seq is not an integer"
    return None


def _record_from_dict(d: Dict[str, Any]) -> Record:
    problem = _field_problem(d)
    if problem is not None:
        raise ValueError(problem)
    if not isinstance(d["payload"], dict):
        raise ValueError("payload is not an object")
    return Record(
        seq=d["seq"],
        ts=str(d["ts"]),
        action=str(d["action"]),
        payload=d["payload"],
        prev_hash=str(d["prev_hash"]),
        self_hash=str(d["self_hash"]),
    )


def _refuse_unless(result: VerifyResult, *allowed: TamperKind) -> None:
    """Raise LogIntegrityError for a finding of any other kind."""
    ids = [rule_for(kind).id for kind in allowed]
    for f in result.scan.findings:
        if f.rule_id not in ids:
            raise LogIntegrityError(
                "the log is damaged: " + f.rule_id + ": " + f.message,
                result,
            )


# (kind, seq or None, detail)
_Break = Tuple[TamperKind, Optional[int], str]


class _Walk:
    """One pass over stored lines, starting behind a known record.

    ``seq`` and ``self_hash`` name the last verified record; before the
    first one they are -1 and the genesis hash. ``size`` is the number
    of bytes seen so far.
    """

    def __init__(
        self,
        seq: int = -1,
        self_hash: str = GENESIS_PREV,
        *,
        size: int = 0,
        expected_head: Optional[str] = None,
    ) -> None:
        self.seq = seq
        self.self_hash = self_hash
        self.size = size
        self.count = 0
        self.breaks: List[_Break] = []
        self.ended = False         # by a HIGH finding
        self.fragment = b""        # half a line at the end of the file
        self.unterminated = False  # complete last line, no newline
        self.lagging = False       # sidecar is one record behind
        self._before: Optional[Tuple[int, str]] = None
        self._anchor = expected_head
        self._anchor_seen = expected_head is None

    def _note(self, kind: TamperKind, seq: Optional[int],
              detail: str) -> None:
        self.breaks.append((kind, seq, detail))
        if rule_for(kind).severity == Severity.HIGH:
            self.ended = True

    def feed(self, raw: bytes) -> None:
        """Walk the lines in order; stop at the first HIGH finding,
        because nothing behind it can be trusted."""
        self.size += len(raw)
        for _number, line, complete in _split_lines(raw):
            seq = self.seq + 1
            if complete and not line:
                self._note(TamperKind.EMPTY_LINE, seq,
                           "empty line at seq=" + str(seq))
                continue
            try:
                d = _parse_line(line)
            except ValueError as e:
                if complete:
                    self._note(TamperKind.MALFORMED_JSON, seq,
                               str(e) + " at seq=" + str(seq))
                else:
                    self.fragment = raw[raw.rfind(b"\n") + 1:]
                    self._note(TamperKind.TRAILING_GARBAGE, seq,
                               "trailing bytes after last newline do "
                               "not parse")
                return
            found = self._judge(d, line)
            if found is not None:
                self._note(*found)
                if self.ended:
                    return
            self._before = (self.seq, self.self_hash)
            self.seq = seq
            self.self_hash = d["self_hash"]
            self.count += 1
            self.unterminated = not complete
            if self._anchor in (self.self_hash, _token(seq, self.self_hash)):
                self._anchor_seen = True

    def _judge(self, d: Dict[str, Any], line: bytes) -> Optional[_Break]:
        """Return the first thing that is wrong with one record."""
        want_seq = self.seq + 1
        problem = _field_problem(d)
        if problem is not None:
            return TamperKind.MISSING_FIELD, want_seq, problem
        seq = d["seq"]
        if seq != want_seq:
            return (TamperKind.SEQ_SKIP, seq,
                    "expected seq " + str(want_seq) + " got " + str(seq))

        # Re-hash the canonical form minus self_hash and compare.
        try:
            core = _canonical_bytes(
                {k: d[k] for k in d if k != "self_hash"}
            )
            if _sha256_hex(core) != d["self_hash"]:
                return (TamperKind.HASH_MISMATCH, seq,
                        "stored self_hash does not match recomputed hash")
            stored = _canonical_bytes(d)
        except RecursionError:
            return (TamperKind.MALFORMED_JSON, seq,
                    "JSON nested too deeply at seq=" + str(seq))
        except ValueError:
            return (TamperKind.NON_CANONICAL_LINE, seq,
                    "the line holds NaN or Infinity, which has no "
                    "canonical form")
        if stored != line:
            return (TamperKind.NON_CANONICAL_LINE, seq,
                    "the hash is right, but the stored bytes are not "
                    "the canonical form of the record")

        if d["prev_hash"] != self.self_hash:
            if seq == 0:
                return (TamperKind.GENESIS_PREV_NONZERO, seq,
                        "first record prev_hash is not the 64-zero genesis")
            return (TamperKind.PREV_LINK_BROKEN, seq,
                    "prev_hash does not match previous record's self_hash")
        return None

    def compare_head(self, exists: bool,
                     head: Optional[Tuple[int, str]]) -> None:
        last_seq = self.seq if self.seq >= 0 else None
        if not exists:
            if last_seq is not None:
                self._note(TamperKind.HEAD_MISSING, last_seq,
                           "the log has records but no head sidecar")
        elif head is None:
            self._note(TamperKind.HEAD_MISMATCH, last_seq,
                       "head sidecar is unreadable")
        elif head == (self.seq, self.self_hash):
            pass
        elif head == self._before:
            self.lagging = True
            self._note(TamperKind.HEAD_LAGGING, last_seq,
                       "head sidecar names the record before the last one")
        else:
            self._note(TamperKind.HEAD_MISMATCH, last_seq,
                       "head sidecar disagrees with chain tail")

    def compare_anchor(self) -> None:
        if not self._anchor_seen:
            self._note(TamperKind.ANCHOR_MISMATCH,
                       self.seq if self.seq >= 0 else None,
                       "the log has no record with the expected head")

    def result(self, require_head: bool) -> VerifyResult:
        """Roll the findings up, HIGH first, otherwise in file order."""
        rows = []
        for found in self.breaks:
            rule = rule_for(found[0])
            severity = rule.severity
            if require_head and found[0] == TamperKind.HEAD_MISSING:
                severity = Severity.HIGH
            rows.append((found, Finding(
                rule_id=rule.id,
                severity=severity,
                message=found[2],
                where=("seq=" + str(found[1]))
                if found[1] is not None else "",
            )))
        rows.sort(key=lambda row: row[1].severity != Severity.HIGH)

        kind, seq, detail = rows[0][0] if rows else (None, None, "")
        if not rows:
            verdict = Verdict.HEALTHY
        elif rows[0][1].severity == Severity.HIGH:
            verdict = Verdict.UNHEALTHY
        else:
            verdict = Verdict.NEEDS_ATTENTION
        return VerifyResult(
            ok=not rows,
            n_records=self.count,
            break_seq=seq,
            break_kind=kind,
            break_detail=detail,
            scan=ScanResult(
                findings=tuple(row[1] for row in rows), verdict=verdict,
            ),
            head=_token(self.seq, self.self_hash)
            if self.seq >= 0 else None,
        )
