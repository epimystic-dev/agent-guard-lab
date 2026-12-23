"""The append-only record: one JSON object per line."""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .readers import Reader
from .rules import finding
from .state import State, Wrong
from .types import RecordError
from .values import MAX_DEPTH, BadValue, decode, loads_strict, show, told

MAX_RECORD_BYTES = 50 * 1024 * 1024
LINE_DEPTH = MAX_DEPTH + 10           # a reading may be MAX_DEPTH deep, and the line wraps it a few times more


class Writer(object):
    """Adds lines to a file that nobody else may write in the meantime."""

    def __init__(self, path: str, size: int):
        self.path = path
        self._size = size

    @classmethod
    def create(cls, path: str) -> "Writer":
        try:
            with open(path, "xb"):
                pass
        except FileExistsError:
            raise RecordError("the record %s exists already. If its task is still open, go on with that one (resume() "
                              "in Python, done or stop on the command line); otherwise choose a new name" % show(path))
        except (OSError, ValueError) as e:
            raise RecordError("the record %s cannot be created: %s" % (show(path), show(told(e))))
        return cls(path, 0)

    def discard(self) -> None:
        with contextlib.suppress(OSError):
            os.unlink(self.path)

    def add(self, event: Dict[str, Any]) -> None:
        text = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        data = text.encode("ascii") + b"\n"
        try:
            with open(self.path, "r+b") as f:
                f.seek(0, os.SEEK_END)
                if f.tell() != self._size:
                    raise RecordError("the record %s was changed by somebody else; one run writes one record"
                                      % show(self.path))
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            raise RecordError("the record %s cannot be written: %s" % (show(self.path), show(told(e))))
        self._size += len(data)


@dataclass(frozen=True)
class Loaded:
    state: State
    events: List[Dict[str, Any]]
    size: int
    appendable: bool                  # False for UTF-16: the lines this tool adds would not fit


def _bad(path: str, rule: str, message: str, line: int = 0) -> RecordError:
    where = show(path) + (":%d" % line if line else "")
    return RecordError("%s: %s" % (where, show(message)), (finding(rule, show(message), where),))


def load(path: str, given: Optional[Dict[str, Reader]] = None) -> Loaded:
    """Read a record and replay it. Raises RecordError with DP-011 or DP-012."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_RECORD_BYTES + 1)
    except FileNotFoundError:
        raise _bad(path, "DP-011", "there is no such record. Write down what should be so first: Run(task, record) in "
                   "Python, expect on the command line")
    except (OSError, ValueError) as e:
        raise _bad(path, "DP-011", "it cannot be opened: %s" % told(e))
    if len(data) > MAX_RECORD_BYTES:
        raise _bad(path, "DP-011", "it is larger than %d bytes" % MAX_RECORD_BYTES)
    try:
        text = decode(data)
    except BadValue as e:
        raise _bad(path, "DP-011", str(e))
    if not text.strip():
        raise _bad(path, "DP-011", "it is empty")
    *lines, rest = text.split("\n")
    state, events = State(), []
    for number, line in enumerate(lines, 1):
        event = _event(path, line, number)
        if number == 1 and event.get("event") != "open":
            raise _bad(path, "DP-011", "this is not a record of this tool: it does not begin with an open line", 1)
        try:
            state.apply(event, given)
        except Wrong as e:
            raise _bad(path, "DP-012", str(e), number)
        events.append(event)
    if rest:
        _event(path, rest, len(lines) + 1, "; the last line is cut off, as after a crash")
        raise _bad(path, "DP-011", "the last line has no line end, as after a crash", len(lines) + 1)
    return Loaded(state, events, len(data), not data.startswith((b"\xff\xfe", b"\xfe\xff")))


def _event(path: str, line: str, number: int, remark: str = "") -> Dict[str, Any]:
    try:
        event = loads_strict(line, LINE_DEPTH)        # a CR before the line end is white space to JSON
    except BadValue as e:
        raise _bad(path, "DP-011", "%s%s" % (e, remark), number)
    if not isinstance(event, dict):
        raise _bad(path, "DP-011", "the line is not a JSON object", number)
    return event
