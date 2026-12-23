"""The rules of a run, with no input or output.

A live run and a saved record go through the same apply(), so a record that this module accepts is a
record that a run could have written.
"""

from __future__ import annotations

import json
import ntpath
import posixpath
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .readers import Reader, Reading, from_spec
from .rules import finding
from .types import Finding, Status
from .values import BadValue, canonical, cut, show

FORMAT = 1
KINDS = ("becomes", "changes", "holds", "stays")
ENDINGS = ("returned", "raised", "interrupted")
MAX_EXPECTATIONS = 1000               # these two keep the time for checking a record in proportion to its size
MAX_ATTEMPTS = 2000
EXPECTATION_RULES = ("DP-001", "DP-002", "DP-003", "DP-010")


class Wrong(Exception):
    """An event that is not allowed here. rule is set if it is an expectation that has to be refused."""

    def __init__(self, message: str, rule: str = ""):
        super().__init__(message)
        self.rule = rule


class Expectation(object):
    def __init__(self, name: str, kind: str, reader: Reader, want: Optional[Reading], first: Reading):
        self.name = name
        self.kind = kind
        self.reader = reader
        self.want = want
        self.first = first
        self.last = first             # the last reading that worked
        self.blind = False            # True if the latest reading did not work
        self.ever_met = self.met(first)

    def met(self, now: Reading) -> bool:
        if now.state == "unread":
            return False
        if self.kind == "stays":
            return now.same(self.first)
        if self.kind == "changes":
            return now.state == "value" and not now.same(self.first) and not self.reader.hollow(now.value)
        return self.want is not None and now.same(self.want)

    def status(self, before: Reading, now: Reading, was_met: bool) -> Status:
        met = self.met(now)
        if now.state == "unread":
            outcome = "unread"
        elif met:
            outcome = "kept" if self.kind == "stays" or self.met(before) else "confirmed"
        elif was_met or self.kind == "stays":
            outcome = "lost"
        elif now.same(before):
            outcome = "unchanged"
        else:
            outcome = "different"
        words = self.reader.words
        return Status(self.name, self.kind, self.reader.about, self.want, before, now, outcome, met,
                      ("" if self.want is None else words(self.want), words(before), words(now)))

    def only_end(self) -> Optional[Reading]:
        """The one reading that would meet this, or None if there are many."""
        return self.first if self.kind == "stays" else self.want


def _place(base: str, reader: Reader) -> str:
    """What is read, whichever way the path is written; empty for a reader of the caller's own.

    It follows from the text alone, so that a record gets the same answer on every machine.
    """
    if not reader.path:
        return ""
    if base.startswith("/"):
        path = posixpath.normpath(posixpath.join(base, reader.path))
    else:
        path = ntpath.normpath(ntpath.join(base, reader.path)).lower()
    return canonical(dict(reader.spec, path=path))


def clash(a: Expectation, b: Expectation) -> str:
    """Why a and b, which read the same place, cannot both be met, or an empty text."""
    for one, two in ((a, b), (b, a)):
        end = two.only_end()
        if end is None or one.met(end):
            continue
        about, words = one.reader.about, one.reader.words
        if one.kind != two.kind and "stays" in (one.kind, two.kind):
            return "%s cannot both stay the same and change" % about
        if one.kind != "changes":
            return "%s cannot end both as %s and as %s" % (about, words(one.only_end()), words(end))
        if end.same(one.first):
            return "%s cannot both change and be what it already is" % about
        return "%s cannot both change and end as %s" % (about, words(end))
    return ""


@dataclass
class Try:
    """One attempt. Until its end is known it counts as interrupted."""

    number: int
    what: str
    because: Optional[str]
    start: Dict[str, Reading]
    ended: str = "interrupted"
    said: str = ""
    confirmed_something: bool = False


class State(object):
    def __init__(self) -> None:
        self.phase = "new"            # new, open, acting, done, stopped
        self.n = 0
        self.task = ""
        self.base = ""
        self.repeats = 1
        self.expectations: Dict[str, Expectation] = {}
        self.places: Dict[str, List[Expectation]] = {}
        self.owed: Dict[str, str] = {}      # refused expectations that were never replaced: name -> rule
        self.attempts: List[Try] = []
        self.statuses: Tuple[Status, ...] = ()       # at the end
        self.closed_at = ""
        self.why = ""

    # ---- questions, which change nothing ----

    def judge(self, readings: Dict[str, Reading], start: Optional[Dict[str, Reading]] = None) -> Tuple[Status, ...]:
        """Compare with the readings at the start of an attempt, or else with the first ones."""
        out = []
        for name, e in self.expectations.items():
            if start is None:
                out.append(e.status(e.first, readings[name], e.ever_met))
            else:
                out.append(e.status(start[name], readings[name], e.met(start[name])))
        return tuple(out)

    def latest(self) -> Tuple[Status, ...]:
        """Where things stand by the last reading of each expectation."""
        return self.judge({name: e.last for name, e in self.expectations.items()})

    def all_met(self, readings: Dict[str, Reading]) -> bool:
        return all(e.met(readings[name]) for name, e in self.expectations.items())

    def objection(self, what: str, because: Optional[str], safe: bool,
                  readings: Dict[str, Reading]) -> Optional[Finding]:
        """Why this attempt must not start, or None."""
        unread = [e.status(e.last, readings[name], False).line()
                  for name, e in self.expectations.items() if readings[name].state == "unread" and not e.blind]
        if unread:                    # if that is known already, this attempt may be the one that repairs it
            return finding("DP-010", "\n".join(unread + ["After look(), an attempt to repair it can start."]))
        moved = ["%s was %s when it was last read and is %s now"
                 % (show(name), e.reader.words(e.last), e.reader.words(readings[name]))
                 for name, e in self.expectations.items()
                 if readings[name].state != "unread" and not readings[name].same(e.last)]
        if moved:
            return finding("DP-004", "\n".join(moved))
        twins = [a for a in self.attempts if a.what == what and not a.confirmed_something
                 and all(_maybe_same(readings[name], r) for name, r in a.start.items())]
        doubtful = [a for a in twins if a.ended != "returned"]
        if doubtful and not safe:
            last = doubtful[-1]
            return finding("DP-006", "attempt %d was the same and ended with: %s"
                           % (last.number, show(last.said or last.ended)))
        tries = [a for a in twins if a.because == because]
        if len(tries) >= self.repeats:
            return finding("DP-005", "attempt %d was the same, from the same readings, and nothing was confirmed"
                           % tries[-1].number)
        return None

    # ---- the one way the state changes ----

    def apply(self, event: Dict[str, Any], given: Optional[Dict[str, Reader]] = None) -> None:
        """Check an event against everything before it, then take it in. given holds the caller's own readers."""
        name = event.get("event")
        known = _EVENTS.get(name) if isinstance(name, str) else None
        if known is None:
            raise Wrong("unknown event %s" % cut(repr(name), 60))
        phase, members, method = known
        if type(event.get("n")) is not int or event["n"] != self.n + 1:
            raise Wrong("the numbering jumps: expected %d, found %s" % (self.n + 1, cut(repr(event.get("n")), 60)))
        odd = set(event) ^ (members | {"n", "event", "at"})
        if odd:
            raise Wrong("event %r has missing or extra members: %s" % (name, cut(", ".join(sorted(odd)), 200)))
        if not isinstance(event["at"], str):
            raise Wrong("the time of event %r is not text" % name)
        if self.phase != phase:
            raise Wrong("event %r is not possible while the run is %s" % (name, self.phase))
        method(self, event, given or {})
        self.n += 1

    def _readings(self, event: Dict[str, Any]) -> Dict[str, Reading]:
        body = event["readings"]
        if not isinstance(body, dict) or set(body) != set(self.expectations):
            raise Wrong("the readings do not cover exactly the expectations")
        return {name: _reading(body[name], e.reader) for name, e in self.expectations.items()}

    def _judged(self, event: Dict[str, Any], readings: Dict[str, Reading],
                start: Optional[Dict[str, Reading]] = None) -> Tuple[Status, ...]:
        statuses = self.judge(readings, start)
        if event["outcomes"] != {s.name: s.outcome for s in statuses}:
            raise Wrong("the outcomes written down do not follow from the readings")
        return statuses

    def _take(self, readings: Dict[str, Reading]) -> None:
        for name, reading in readings.items():
            e = self.expectations[name]
            e.blind = reading.state == "unread"
            if not e.blind:
                e.last = reading
                e.ever_met = e.ever_met or e.met(reading)

    def _open(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        if type(e["format"]) is not int or e["format"] != FORMAT:
            raise Wrong("format %s is not known" % cut(repr(e["format"]), 60))
        if not in_words(e["task"]) or not in_words(e["base"]) or type(e["repeats"]) is not int or e["repeats"] < 1:
            raise Wrong("task, base and repeats are not usable")
        self.phase, self.task, self.base, self.repeats = "open", e["task"], e["base"], e["repeats"]

    def _expect(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        name, kind = e["name"], e["kind"]
        if not in_words(name) or name in self.expectations:
            raise Wrong("the name of an expectation must be new, non-empty text")
        if len(self.expectations) >= MAX_EXPECTATIONS:
            raise Wrong("more than %d expectations" % MAX_EXPECTATIONS)
        if kind not in KINDS:
            raise Wrong("unknown kind of expectation %s" % cut(repr(kind), 60))
        try:
            reader = from_spec(e["reader"], name, given)
        except BadValue as problem:
            raise Wrong(str(problem))
        want = None if e["want"] is None else _reading(e["want"], reader)
        first = _reading(e["first"], reader)
        if (want is None) != (kind in ("changes", "stays")) or (want is not None and want.state == "unread"):
            raise Wrong("the expected value does not fit the kind %r" % kind)
        new = Expectation(name, kind, reader, want, first)
        neighbours = self._refuse_if_useless(new)
        self.expectations[name] = new
        neighbours.append(new)
        self.owed.pop(name, None)

    def _refuse_if_useless(self, new: Expectation) -> List[Expectation]:
        """Raise Wrong, or return the expectations about the same place."""
        first = new.first
        if first.state == "unread":
            raise Wrong(new.status(first, first, False).line(), "DP-010")
        found = "%s: %s is" % (new.name, new.reader.about), new.reader.words(first)
        if new.kind == "becomes" and new.met(first):
            raise Wrong("%s already %s, so a later reading could not show that anything was done. If that is fine, use "
                        "holds() in Python or --already-ok on the command line." % found, "DP-001")
        if new.kind == "stays" and first.state == "absent" and not new.reader.can_stay_absent:
            raise Wrong("%s %s, so there is nothing to keep. Check the path." % found, "DP-001")
        place = _place(self.base, new.reader)
        neighbours = self.places.setdefault(place, []) if place else []
        for other in neighbours:
            why = clash(other, new)
            if why:
                raise Wrong("%s contradicts %s: %s" % (new.name, other.name, why), "DP-002")
        return neighbours

    def _not_expected(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        if not in_words(e["name"]) or e["name"] in self.expectations or e["kind"] not in KINDS \
                or e["rule"] not in EXPECTATION_RULES or not isinstance(e["why"], str):
            raise Wrong("the refused expectation is not described correctly")
        self.owed[e["name"]] = e["rule"]

    def _look(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        self._take(self._readings(e))

    def _refused(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        if not in_words(e["what"]) or not (e["because"] is None or in_words(e["because"])):
            raise Wrong("the refused attempt is not described correctly")
        readings = self._readings(e)
        reasons = [self.objection(e["what"], e["because"], safe, readings) for safe in (False, True)]
        if e["rule"] not in [r.rule_id for r in reasons if r is not None]:
            raise Wrong("an attempt was refused for %s, which does not follow from the readings"
                        % cut(repr(e["rule"]), 60))

    def _attempt(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        if not self.expectations:
            raise Wrong("an attempt without any expectation")
        if len(self.attempts) >= MAX_ATTEMPTS:
            raise Wrong("more than %d attempts" % MAX_ATTEMPTS)
        if type(e["number"]) is not int or e["number"] != len(self.attempts) + 1 or not in_words(e["what"]) \
                or not (e["because"] is None or in_words(e["because"])) or type(e["repeat_is_safe"]) is not bool:
            raise Wrong("the attempt is not described correctly")
        readings = self._readings(e)
        against = self.objection(e["what"], e["because"], e["repeat_is_safe"], readings)
        if against is not None:
            raise Wrong("an attempt was made that had to be refused: %s" % against.message)
        self.attempts.append(Try(e["number"], e["what"], e["because"], readings))
        self.phase = "acting"

    def _after(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        attempt = self.attempts[-1]
        if type(e["number"]) is not int or e["number"] != attempt.number or e["ended"] not in ENDINGS \
                or not (e["said"] is None or isinstance(e["said"], str)):
            raise Wrong("the end of the attempt is not described correctly")
        if e["ended"] == "interrupted":
            if e["readings"] is not None or e["outcomes"] is not None:
                raise Wrong("an interrupted attempt is not read back")
        else:
            readings = self._readings(e)
            statuses = self._judged(e, readings, attempt.start)
            attempt.confirmed_something = any(s.outcome == "confirmed" for s in statuses)
            self._take(readings)
        attempt.ended, attempt.said = e["ended"], e["said"] or ""
        self.phase = "open"

    def _not_done(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        readings = self._readings(e)
        self._judged(e, readings)
        if self.all_met(readings) and not self.owed:
            raise Wrong("done was refused although everything was as expected")
        self._take(readings)

    def _done(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        if not self.expectations:
            raise Wrong("done without any expectation")
        if self.owed:
            raise Wrong("the task was closed as done although a refused expectation was never replaced")
        readings = self._readings(e)
        if not self.all_met(readings):
            raise Wrong("the task was closed as done although its own readings say otherwise")
        self._close("done", e, readings)

    def _stopped(self, e: Dict[str, Any], given: Dict[str, Reader]) -> None:
        if not in_words(e["why"]):
            raise Wrong("a stopped task needs a reason")
        self._close("stopped", e, self._readings(e))
        self.why = e["why"]

    def _close(self, phase: str, e: Dict[str, Any], readings: Dict[str, Reading]) -> None:
        self.statuses = self._judged(e, readings)
        self._take(readings)
        self.phase, self.closed_at = phase, e["at"]


def in_words(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _maybe_same(a: Reading, b: Reading) -> bool:
    """For recognising a repetition: an unread place may well be as it was."""
    return a.same(b) or "unread" in (a.state, b.state)


def _reading(obj: Any, reader: Reader) -> Reading:
    try:
        reading = Reading.from_json(obj)
    except BadValue as e:
        raise Wrong("a reading is not usable: %s" % e)
    if not reader.fits(reading):
        raise Wrong("%s cannot have given %s" % (reader.about, cut(json.dumps(obj), 80)))
    return reading


# event: (the phase it belongs to, its members besides n, event and at, what it does)
_EVENTS: Dict[str, Tuple[str, set, Callable[[State, Dict[str, Any], Dict[str, Reader]], None]]] = {
    "open": ("new", {"format", "task", "base", "repeats"}, State._open),
    "expect": ("open", {"name", "kind", "reader", "want", "first"}, State._expect),
    "not-expected": ("open", {"name", "kind", "rule", "why"}, State._not_expected),
    "look": ("open", {"readings"}, State._look),
    "attempt": ("open", {"number", "what", "because", "repeat_is_safe", "readings"}, State._attempt),
    "after": ("acting", {"number", "ended", "said", "readings", "outcomes"}, State._after),
    "refused": ("open", {"what", "because", "rule", "readings"}, State._refused),
    "not-done": ("open", {"readings", "outcomes"}, State._not_done),
    "done": ("open", {"readings", "outcomes"}, State._done),
    "stopped": ("open", {"why", "readings", "outcomes"}, State._stopped),
}
