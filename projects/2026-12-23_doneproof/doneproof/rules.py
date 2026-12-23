"""Everything the tool can say, in one table."""

from __future__ import annotations

from typing import Iterable, Tuple

from .types import Finding, Rule, Severity, Status, Verdict
from .values import show, show_lines

H, M = Severity.HIGH, Severity.MEDIUM

ALL_RULES: Tuple[Rule, ...] = (
    Rule("DP-001", "shows-nothing", H,
         "the expectation cannot tell success from failure: it is already met, or there is nothing there to keep",
         "Write it again in a way that would show it if nothing had been done."),
    Rule("DP-002", "cannot-both-be", H,
         "two expectations of the same run cannot both be met",
         "Drop one of them; a task that contradicts itself cannot be finished."),
    Rule("DP-003", "unsteady", H,
         "two readings in a row, with nothing done in between, differ",
         "Read something that only moves when it is changed, not a clock, a counter or a log."),
    Rule("DP-004", "moved", H,
         "the outside changed since it was last read, so the attempt would start from an old picture",
         "Call look(), take the new readings into account, then try again."),
    Rule("DP-005", "same-try", H,
         "the same attempt was already made from the same starting point and did not work",
         "Try something else, or give because= with what is different this time."),
    Rule("DP-006", "in-doubt", H,
         "the same attempt was already made and raised an error or broke off, so it may still arrive",
         "Look again later. Repeat it only if doing it twice is harmless: give repeat_is_safe=True and because=."),
    Rule("DP-007", "unchanged", H,
         "what was expected to change is still as it was",
         "Check that the action reached this place. It may also arrive late: read again before repeating it."),
    Rule("DP-008", "different", H,
         "it changed, but not to what was expected",
         "Look at the new value before acting again; something did happen."),
    Rule("DP-009", "lost", H,
         "it was as expected at an earlier reading and is not any more",
         "Compare the readings and check every step since the last good one, the latest too, before repairing it."),
    Rule("DP-010", "unread", H,
         "it could not be read, so nothing is known about it",
         "Make it readable, then read it again. Unread is neither success nor failure."),
    Rule("DP-011", "record-unreadable", H,
         "the record is missing, empty or not in the expected form",
         "Check the path. If the file is there, it is damaged, and mending it by hand would take away its meaning."),
    Rule("DP-012", "record-contradicts-itself", H,
         "the record says something its own readings do not support",
         "Do not rely on this record; look at the outside directly."),
    Rule("DP-013", "still-open", M,
         "the record has no end: the task was neither done nor stopped",
         "Finish it with done or stop."),
    Rule("DP-014", "stopped", M,
         "the task was given up, not done",
         "Read the reason and the list of what is and is not as expected."),
    Rule("DP-015", "no-change-shown", M,
         "the task was closed as done without a single confirmed change",
         "This is right for a task that only had to make sure of something. Otherwise the expectations were too weak."),
    Rule("DP-016", "not-read-here", M,
         "the expectation uses a reader of the caller's own, which cannot be repeated here",
         "Pass the reader to verify(), or check this one by hand."),
)

_BY_ID = {r.id: r for r in ALL_RULES}
_OUTCOME_RULE = {"unchanged": "DP-007", "different": "DP-008", "lost": "DP-009", "unread": "DP-010"}


def finding(rule_id: str, message: str, where: str = "") -> Finding:
    rule = _BY_ID[rule_id]
    return Finding(rule.id, rule.severity, show_lines(message.split("\n")), show(where), rule.hint)


def unmet(statuses: Iterable[Status], where: str = "") -> Tuple[Finding, ...]:
    """One finding for every expectation that is not met."""
    return tuple(finding(_OUTCOME_RULE[s.outcome], s.line(), where) for s in statuses if not s.met)


def rollup(findings: Iterable[Finding]) -> Verdict:
    severities = {f.severity for f in findings}
    if Severity.HIGH in severities:
        return Verdict.UNHEALTHY
    return Verdict.NEEDS_ATTENTION if severities else Verdict.HEALTHY
