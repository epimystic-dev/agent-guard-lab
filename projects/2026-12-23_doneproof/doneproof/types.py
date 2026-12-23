"""Shared result types and the errors."""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from .readers import Reading
from .values import show, show_lines


class Severity(str, enum.Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Verdict(str, enum.Enum):
    HEALTHY = "healthy"
    NEEDS_ATTENTION = "needs-attention"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    summary: str
    hint: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    where: str = ""
    hint: str = ""

    def to_json(self) -> Dict[str, Any]:
        return {"rule_id": self.rule_id, "severity": self.severity.value, "message": self.message,
                "where": self.where, "hint": self.hint}


@dataclass(frozen=True)
class ScanResult:
    findings: Tuple[Finding, ...]
    verdict: Verdict

    def to_json(self) -> Dict[str, Any]:
        return {"findings": [f.to_json() for f in self.findings], "verdict": self.verdict.value}


@dataclass(frozen=True)
class Status:
    """One expectation at one moment."""

    name: str
    kind: str
    about: str
    want: Optional[Reading]
    before: Reading
    now: Reading
    outcome: str
    met: bool
    words: Tuple[str, str, str]       # want, before and now, in the reader's own words

    def _parts_moved(self) -> str:
        """Which files of a folder moved. Known only to the process that read it both times."""
        old, new = self.before.detail, self.now.detail
        if old is None or new is None:
            return ""
        parts = []
        for word, names in (("changed", [n for n in new if n in old and new[n] != old[n]]),
                            ("added", [n for n in new if n not in old]),
                            ("removed", [n for n in old if n not in new])):
            if names:
                more = " and %d more" % (len(names) - 5) if len(names) > 5 else ""
                parts.append("%s: %s%s" % (word, ", ".join(sorted(names)[:5]), more))
        return " (%s)" % "; ".join(parts) if parts else ""

    def _other_type(self) -> str:
        """Points out that "2.0" is not 2, which is easy to overlook."""
        if self.want is None or self.want.state != "value" or self.now.state != "value":
            return ""
        text = isinstance(self.want.value, str)
        return "" if text == isinstance(self.now.value, str) else " as text" if text else " (not as text)"

    def line(self) -> str:
        """The outcome in one line of plain ASCII."""
        want, before, now = self.words
        if want:
            expected = ", expected %s%s" % (want, self._other_type())
        else:
            expected = ", expected new content" if self.outcome == "different" \
                else ", expected a change (writing the same again is none)"
        if self.outcome == "unread":
            body = "could not be read: %s" % self.now.note
        elif self.outcome == "kept" and self.now.same(self.before):
            body = "%s, as before" % now
        elif self.outcome == "kept":
            body = "%s -> %s, still as expected" % (before, now)
        elif self.outcome == "confirmed":
            body = "%s -> %s%s" % (before, now, self._parts_moved())
        elif self.outcome == "unchanged":
            body = "still %s%s" % (now, expected)
        elif self.outcome == "different":
            body = "%s -> %s%s%s" % (before, now, expected, self._parts_moved())
        elif self.kind == "stays":
            body = "was to stay %s, is now %s%s" % (before, now, self._parts_moved())
        else:
            body = "was as expected at an earlier reading, is now %s%s%s" % (now, expected, self._parts_moved())
        return show("%-9s  %s: %s [%s]" % (self.outcome, self.name, body, self.about))

    def to_json(self) -> Dict[str, Any]:
        return {"name": self.name, "kind": self.kind, "reads": self.about,
                "want": None if self.want is None else self.want.to_json(),
                "before": self.before.to_json(), "now": self.now.to_json(), "outcome": self.outcome, "met": self.met}


def confirmed_names(statuses: Tuple[Status, ...]) -> Tuple[str, ...]:
    return tuple(s.name for s in statuses if s.outcome == "confirmed")


def _count(number: int, noun: str) -> str:
    return "%d %s%s" % (number, noun, "" if number == 1 else "s")


@dataclass(frozen=True)
class Report:
    """What done() and stop() return: the readings, not the story."""

    state: str
    task: str
    statuses: Tuple[Status, ...]
    attempts: int
    unfinished: int
    at: str
    why: str = ""

    @property
    def confirmed(self) -> Tuple[str, ...]:
        return confirmed_names(self.statuses)

    def __str__(self) -> str:
        return self.text()

    def text(self, headline: str = "") -> str:
        """Plain ASCII, ready to paste into a final message."""
        lines = ["%s: %s" % (headline or ("DONE" if self.state == "done" else "STOPPED, NOT DONE"), self.task)]
        if self.why:
            lines.append("  reason: %s" % self.why)
        lines += ["  " + s.line() for s in self.statuses]
        broken_off = ", %d of them ended without returning" % self.unfinished if self.unfinished else ""
        tries = " %s recorded%s." % (_count(self.attempts, "attempt"), broken_off) if self.attempts else ""
        lines.append("  %d of %d as expected, %s confirmed.%s Read at %s." % (
            sum(1 for s in self.statuses if s.met), len(self.statuses), _count(len(self.confirmed), "change"),
            tries, self.at))
        lines.append("  Only what is listed was read. Who or what made a change is not shown by a reading.")
        return show_lines(lines)

    def to_json(self) -> Dict[str, Any]:
        return {"state": self.state, "task": self.task, "why": self.why, "at": self.at, "attempts": self.attempts,
                "unfinished_attempts": self.unfinished, "expectations": [s.to_json() for s in self.statuses]}


class DoneproofError(Exception):
    """Base of every error here. str() is plain ASCII and can be handed to a model or a console as it is.

    findings names the rules; statuses holds what was read, if anything was.
    """

    def __init__(self, message: str, findings: Tuple[Finding, ...] = (), statuses: Tuple[Status, ...] = ()):
        super().__init__(show_lines(message.split("\n")))
        self.findings = tuple(findings)
        self.statuses = tuple(statuses)

    @property
    def rules(self) -> Tuple[str, ...]:
        return tuple(f.rule_id for f in self.findings)


class RunError(DoneproofError):
    """The library was used in a way that has no meaning, such as acting after the end."""


class ExpectationRefused(DoneproofError):
    """An expectation that could not show anything, or that contradicts another one."""


class AttemptRefused(DoneproofError):
    """The attempt was not started."""


class NotDone(DoneproofError):
    """done() was refused; statuses says what was read."""


class RecordError(DoneproofError):
    """The record cannot be read, cannot be written, or contradicts itself."""
