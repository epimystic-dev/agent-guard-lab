"""Run: one task, from the first look at the outside to a confirmed end."""

from __future__ import annotations

import contextlib
import copy
import datetime
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

from .readers import Reader, Reading, own
from .record import Writer, load
from .rules import finding, rollup, unmet
from .state import FORMAT, State, Try, Wrong, in_words
from .types import (
    AttemptRefused,
    ExpectationRefused,
    Finding,
    NotDone,
    RecordError,
    Report,
    RunError,
    ScanResult,
    Status,
    Verdict,
    confirmed_names,
)
from .values import cut, show, told

ReaderLike = Union[Reader, Callable[[], Any]]
Event = Dict[str, Any]
MAX_PAUSE = 86400                     # seconds; much longer ones are more than a clock can wait


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _to_json(readings: Dict[str, Reading]) -> Dict[str, Any]:
    return {name: r.to_json() for name, r in readings.items()}


def _outcomes(statuses: Tuple[Status, ...]) -> Dict[str, str]:
    return {s.name: s.outcome for s in statuses}


class Run(object):
    """One task. Write down what should be so outside, act, and let done() decide from fresh readings."""

    def __init__(self, task: str, record: Optional[str] = None, *, base: Optional[str] = None, repeats: int = 1,
                 rereads: int = 0, pause: float = 0.5, on_event: Optional[Callable[[Event], Any]] = None,
                 clock: Callable[[], str] = _now, sleep: Callable[[float], Any] = time.sleep):
        self._setup(rereads, pause, on_event, clock, sleep)
        if not in_words(task):
            raise ValueError("a run needs a task in words")
        if type(repeats) is not int or repeats < 1:
            raise ValueError("repeats must be a whole number, 1 or more")
        folder = os.path.abspath(os.getcwd() if base is None else os.fspath(base))
        if not isinstance(folder, str):
            raise TypeError("the base folder must be text")
        if base == "" or not os.path.isdir(folder):
            raise ValueError("the base folder is not there: %s" % show(folder))
        self._state = State()
        self._events: List[Event] = []
        self._writer = None if record is None else Writer.create(os.path.abspath(os.fspath(record)))
        try:
            self._write({"event": "open", "format": FORMAT, "task": task, "base": folder, "repeats": repeats})
        except BaseException:
            if self._writer is not None:
                self._writer.discard()       # made a moment ago, and there is no run that could go on with it
            raise

    def _setup(self, rereads, pause, on_event, clock, sleep) -> None:
        if type(rereads) is not int or rereads < 0:
            raise ValueError("rereads must be a whole number, 0 or more")
        if isinstance(pause, bool) or not isinstance(pause, (int, float)) or not 0 <= pause <= MAX_PAUSE:
            raise ValueError("pause must be a number of seconds from 0 to %d" % MAX_PAUSE)
        self._rereads, self._pause, self._on_event, self._clock, self._sleep = rereads, pause, on_event, clock, sleep
        self._broken = False
        self._busy = threading.Lock()

    @property
    def state(self) -> str:
        """"open", "acting" (inside an attempt), "done" or "stopped"."""
        if self._broken and self._state.phase in ("done", "stopped"):
            return "open"             # an end that could not be recorded is no end
        return self._state.phase

    @property
    def events(self) -> Tuple[Event, ...]:
        return tuple(copy.deepcopy(self._events))

    # ---- events and readings ----

    @contextlib.contextmanager
    def _alone(self, doing: str) -> Iterator[None]:
        """Reading, judging and writing belong together: whatever comes in between could overturn the reading."""
        if not self._busy.acquire(blocking=False):
            raise RunError("%s is not possible: this run is busy with another call, from another thread or from inside "
                           "a reader" % doing)
        try:
            self._must_be_open(doing)
            yield
        finally:
            self._busy.release()

    def _write(self, event: Event, given: Optional[Dict[str, Reader]] = None) -> None:
        event = dict(event, n=self._state.n + 1, at=self._clock())
        self._broken = True               # stays so if the record or on_event fails, or an interruption comes between
        try:
            self._state.apply(event, given)
        except Wrong as e:
            self._broken = False          # nothing was taken in
            if e.rule:
                raise
            raise RunError(str(e))
        if self._writer is not None:
            self._writer.add(event)
        self._events.append(event)
        if self._on_event is not None:
            self._on_event(copy.deepcopy(event))
        self._broken = False

    def _must_be_open(self, doing: str) -> None:
        if self._broken:
            raise RunError("%s is not possible: an event could not be recorded, so this run cannot go on" % doing)
        if self._state.phase == "acting":
            raise RunError("%s is not possible inside an attempt" % doing)
        if self._state.phase != "open":
            raise RunError("%s is not possible: this run is %s" % (doing, self._state.phase))

    def _read(self) -> Dict[str, Reading]:
        return {name: e.reader.read(self._state.base) for name, e in self._state.expectations.items()}

    def _read_patiently(self) -> Dict[str, Reading]:
        """Read, and again up to rereads times while something is not as expected yet."""
        readings = self._read()
        for _ in range(self._rereads):
            if self._state.all_met(readings):
                break
            self._sleep(self._pause)
            readings = self._read()
        return readings

    # ---- before acting: what should be so ----

    def becomes(self, name: str, reader: ReaderLike, value: Any) -> None:
        """Not so now, must be so at the end."""
        self._expect(name, "becomes", reader, value)

    def changes(self, name: str, reader: ReaderLike) -> None:
        """Must be there at the end and differ from now. Use it when the new value cannot be known."""
        self._expect(name, "changes", reader)

    def holds(self, name: str, reader: ReaderLike, value: Any) -> None:
        """Must be so at the end; it does not matter whether it already is."""
        self._expect(name, "holds", reader, value)

    def stays(self, name: str, reader: ReaderLike) -> None:
        """Must be the same at the end as now."""
        self._expect(name, "stays", reader)

    def _expect(self, name: str, kind: str, reader: ReaderLike, *value: Any) -> None:
        with self._alone("an expectation"):
            self._expect_alone(name, kind, reader, *value)

    def _expect_alone(self, name: str, kind: str, reader: ReaderLike, *value: Any) -> None:
        if not in_words(name):
            raise ValueError("an expectation needs a name in words")
        if name in self._state.expectations:
            raise ValueError("there is already an expectation named %s" % show(name))
        if not isinstance(reader, Reader):
            reader = own(name, reader)
        want = reader.wanted(value[0]) if value else None
        self._keep_record_apart(reader)
        first = reader.read(self._state.base)
        if first.state != "unread":
            again = reader.read(self._state.base)
            if again.state == "unread":
                first = again
            elif not again.same(first):
                self._refuse(name, kind, "DP-003", "%s: %s gave %s and then %s, with nothing done in between"
                             % (name, reader.about, reader.words(first), reader.words(again)))
        try:
            self._write({"event": "expect", "name": name, "kind": kind, "reader": reader.spec,
                         "first": first.to_json(), "want": None if want is None else want.to_json()}, {name: reader})
        except Wrong as e:
            self._refuse(name, kind, e.rule, str(e))
        self._keep({name: first})
        self._state.expectations[name].first = first

    def _refuse(self, name: str, kind: str, rule: str, why: str) -> None:
        self._write({"event": "not-expected", "name": name, "kind": kind, "rule": rule, "why": cut(why, 500)})
        refusal = finding(rule, show(why))
        raise ExpectationRefused("%s\n%s" % (refusal.message, refusal.hint), (refusal,))

    def _keep(self, readings: Dict[str, Reading]) -> None:
        """Keep the live readings: unlike their written form they still know the parts of a folder."""
        for name, reading in readings.items():
            if reading.state != "unread":
                self._state.expectations[name].last = reading

    def _keep_record_apart(self, reader: Reader) -> None:
        """Writing the record must never look like the change that was expected."""
        if self._writer is None or not reader.path:
            return
        watched = os.path.join(self._state.base, reader.path)
        place = os.path.realpath(self._writer.path)
        while True:
            if _same_file(watched, place):
                raise ValueError("the record file lies in what is being watched; keep it somewhere else")
            place, before = os.path.dirname(place), place
            if not reader.reads_folder or place == before:
                return

    # ---- acting ----

    def look(self) -> Tuple[Status, ...]:
        """Read everything again and accept it as the current picture."""
        with self._alone("look()"):
            readings = self._read()
            statuses = self._state.judge(readings)
            self._write({"event": "look", "readings": _to_json(readings)})
            self._keep(readings)
            return statuses

    def attempt(self, what: str, because: Optional[str] = None, *, repeat_is_safe: bool = False) -> "Attempt":
        """One try, used as: with run.attempt("...") as a: act()"""
        return Attempt(self, what, because, repeat_is_safe)

    # ---- the end ----

    def _report(self) -> Report:
        s = self._state
        unfinished = sum(1 for a in s.attempts if a.ended != "returned")
        return Report(s.phase, s.task, s.statuses, len(s.attempts), unfinished, s.closed_at, s.why)

    def done(self) -> Report:
        """Read everything again; return a Report if all of it is as expected, otherwise raise NotDone."""
        with self._alone("done()"):
            state = self._state
            if not state.expectations and not state.owed:
                raise RunError("nothing was expected, so nothing can be confirmed; write an expectation first")
            readings = self._read_patiently()
            statuses = state.judge(readings)
            event = {"event": "done", "readings": _to_json(readings), "outcomes": _outcomes(statuses)}
            if state.all_met(readings) and not state.owed:
                self._write(event)
                state.statuses = statuses     # the live ones, see _keep()
                return self._report()
            self._write(dict(event, event="not-done"))
            self._keep(readings)
            raise self._not_done(statuses)

    def _not_done(self, statuses: Tuple[Status, ...]) -> NotDone:
        owed = tuple(
            finding(rule, "%s: refused when it was written, and never replaced under the same name" % show(name))
            for name, rule in self._state.owed.items())
        findings = unmet(statuses) + owed
        lines = ["NOT DONE: %s" % show(self._state.task)]
        lines += ["  " + s.line() for s in statuses]
        lines += ["  missing    " + f.message for f in owed]
        lines += ["  " + hint for hint in dict.fromkeys(f.hint for f in findings)]
        return NotDone("\n".join(lines), findings, statuses)

    def stop(self, why: str) -> Report:
        """End the run without claiming it is done. The report says what is and is not as expected."""
        with self._alone("stop()"):
            if not in_words(why):
                raise ValueError("stopping needs a reason in words")
            readings = self._read()
            statuses = self._state.judge(readings)
            self._write({"event": "stopped", "why": why, "readings": _to_json(readings),
                         "outcomes": _outcomes(statuses)})
            self._state.statuses = statuses
            return self._report()


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False                  # one of them is not there or not readable, and then it is not watched either


class Attempt(object):
    """One try. What the action says goes to said(); what happened is read from outside when the block ends."""

    def __init__(self, run: Run, what: str, because: Optional[str], repeat_is_safe: bool):
        if not in_words(what):
            raise ValueError("an attempt needs a description of what is tried")
        if because is not None and not in_words(because):
            raise ValueError("because must be words, or be left out")
        if type(repeat_is_safe) is not bool:
            raise TypeError("repeat_is_safe is True or False")
        self._run, self._what, self._because, self._safe = run, what, because, repeat_is_safe
        self._try: Optional[Try] = None
        self._said: Optional[str] = None
        self.number = 0
        self.ended = ""
        self.statuses: Tuple[Status, ...] = ()

    def __enter__(self) -> "Attempt":
        with self._run._alone("an attempt"):
            self._start()
        return self

    def _start(self) -> None:
        run, state = self._run, self._run._state
        if self.number:
            raise RunError("this attempt was already made; ask for a new one")
        if not state.expectations:
            raise RunError("nothing is expected, so an attempt could not be judged; write an expectation first")
        start = run._read()
        event = {"what": self._what, "because": self._because, "readings": _to_json(start)}
        against = state.objection(self._what, self._because, self._safe, start)
        if against is not None:
            run._write(dict(event, event="refused", rule=against.rule_id))
            raise AttemptRefused("%s\n%s" % (against.message, against.hint), (against,), state.judge(start))
        self.number = len(state.attempts) + 1
        run._write(dict(event, event="attempt", number=self.number, repeat_is_safe=self._safe))
        self._try = state.attempts[-1]
        self._try.start = start           # the live readings, see Run._keep()

    def said(self, report: Any) -> None:
        """Keep what the action reported, next to the readings and never in their place."""
        try:
            text = str(report)
        except Exception:  # noqa: BLE001 - a report that cannot be shown must not look like a failed action
            text = "(a %s that cannot be shown)" % type(report).__name__
        self._said = cut(text, 1000)

    def __exit__(self, kind, error, trace) -> None:
        if error is not None:
            self.said(told(error))
        with self._run._busy:             # inside an attempt other calls are refused at once, so this never waits long
            if error is not None and not isinstance(error, Exception):
                self._close("interrupted")
                return
            try:
                readings = self._run._read_patiently()
            except BaseException as stop:     # Ctrl-C while reading back: nothing is known about this attempt
                self.said(told(stop))
                self._close("interrupted")
                raise
            self._close("returned" if error is None else "raised", readings)

    def _close(self, ended: str, readings: Optional[Dict[str, Reading]] = None) -> None:
        run, self.ended = self._run, ended
        event: Event = {"event": "after", "number": self.number, "ended": ended, "said": self._said,
                        "readings": None, "outcomes": None}
        if readings is None:
            run._write(event)
            return
        self.statuses = run._state.judge(readings, self._try.start)
        run._write(dict(event, readings=_to_json(readings), outcomes=_outcomes(self.statuses)))
        run._keep(readings)

    @property
    def confirmed(self) -> Tuple[str, ...]:
        """The expectations that were not met, or not readable, before this attempt and are met after it."""
        return confirmed_names(self.statuses)

    @property
    def all_met(self) -> bool:
        return bool(self.statuses) and all(s.met for s in self.statuses)


# ---- a saved record ----


def _given(readers: Optional[Dict[str, Callable[[], Any]]]) -> Dict[str, Reader]:
    return {name: own(name, function) for name, function in (readers or {}).items()}


def _own_names(state: State) -> List[str]:
    return [name for name, e in state.expectations.items() if e.reader.spec["type"] == "own"]


def _check_given(state: State, given: Dict[str, Reader]) -> None:
    for name in given:
        if name not in _own_names(state):
            raise ValueError("the record has no expectation %s with a reader of your own" % show(name))


def _is_here(folder: str) -> bool:
    return os.path.isabs(folder) and os.path.isdir(folder)


def resume(record: str, readers: Optional[Dict[str, Callable[[], Any]]] = None, *,
           rereads: int = 0, pause: float = 0.5, on_event: Optional[Callable[[Event], Any]] = None,
           clock: Callable[[], str] = _now, sleep: Callable[[float], Any] = time.sleep) -> Run:
    """Continue a run from its record. Readers of your own must be given again, by expectation name."""
    run = Run.__new__(Run)
    run._setup(rereads, pause, on_event, clock, sleep)
    given = _given(readers)
    path = os.fspath(record)
    loaded = load(path, given)
    state = loaded.state
    _check_given(state, given)
    if state.phase in ("done", "stopped"):
        raise RunError("the record %s was closed before, as %s (%s). That says nothing about a new task, which needs a "
                       "new record; verify checks a closed one again"
                       % (show(path), state.phase, show(cut(state.task, 200))))
    missing = [show(name) for name in _own_names(state) if name not in given]
    if missing:
        raise RunError("these expectations use readers of your own, which must be given again: %s" % ", ".join(missing))
    if not _is_here(state.base):
        raise RunError("the folder the run was made in is not here: %s" % show(state.base))
    if not loaded.appendable:
        raise RecordError("the record %s was converted to UTF-16, so it can be checked but not continued" % show(path))
    run._state, run._events, run._writer = state, loaded.events, Writer(os.path.abspath(path), loaded.size)
    if state.phase == "acting":
        run._write({"event": "after", "number": state.attempts[-1].number, "ended": "interrupted",
                    "said": "the program ended before the attempt did", "readings": None, "outcomes": None})
    return run


@dataclass(frozen=True)
class Check:
    """What verify() found: two answers that must not be mixed up, and the findings behind them."""

    record: str                       # "consistent", "contradicts itself" or "unreadable"
    outside: str                      # "matches", "differs", "not fully read" or "not checked"
    state: str                        # "open", "done", "stopped" or "unknown"
    task: str
    statuses: Tuple[Status, ...]
    scan: ScanResult


def verify(record: str, *, outside: bool = True, base: Optional[str] = None,
           readers: Optional[Dict[str, Callable[[], Any]]] = None) -> Check:
    """Check a saved record: does it agree with itself, and does the outside still agree with it?"""
    given = _given(readers)
    path = os.fspath(record)
    try:
        state = load(path, given).state
    except RecordError as e:
        if "DP-011" in e.rules:
            return Check("unreadable", "not checked", "unknown", "", (), ScanResult(e.findings, Verdict.UNKNOWN))
        return Check("contradicts itself", "not checked", "unknown", "", (), ScanResult(e.findings, Verdict.UNHEALTHY))
    _check_given(state, given)
    findings = _about_the_end(state, path)
    statuses, answer = state.statuses, "not checked"
    if state.phase in ("open", "acting"):
        statuses = state.latest()
    elif state.phase == "done" and outside:
        folder = state.base if base is None else os.path.abspath(base) if base else ""
        statuses = _look_again(state, folder, given)
        not_read = [name for name in _own_names(state) if name not in given]
        findings += unmet(statuses, path)
        findings += [finding("DP-016", "%s: not read again, because its reader is the caller's own" % show(name), path)
                     for name in not_read]
        answer = _answer(statuses, bool(not_read))
    phase = "open" if state.phase == "acting" else state.phase
    return Check("consistent", answer, phase, state.task, statuses, ScanResult(tuple(findings), rollup(findings)))


def _about_the_end(state: State, where: str) -> List[Finding]:
    if state.phase == "stopped":
        return [finding("DP-014", "stopped, not done: %s" % show(state.why), where)]
    if state.phase == "acting":
        middle = " It breaks off in the middle of attempt %d." % len(state.attempts)
        return [finding("DP-013", "the record ends without done or stop." + middle, where)]
    if state.phase == "open":
        return [finding("DP-013", "the record ends without done or stop.", where)]
    if not confirmed_names(state.statuses):
        return [finding("DP-015", "closed as done, but every expectation was already met at the start", where)]
    return []


def _look_again(state: State, folder: str, given: Dict[str, Reader]) -> Tuple[Status, ...]:
    """Everything was met when the task was closed, so what is not met now was lost or cannot be read."""
    here = _is_here(folder)
    statuses = []
    for name, e in state.expectations.items():
        if name in _own_names(state) and name not in given:
            continue
        now = e.reader.read(folder) if here else Reading.unread("the folder the record belongs to is not here")
        statuses.append(e.status(e.first, now, True))
    return tuple(statuses)


def _answer(statuses: Tuple[Status, ...], incomplete: bool) -> str:
    if any(s.outcome == "lost" for s in statuses):
        return "differs"
    if incomplete or any(s.outcome == "unread" for s in statuses):
        return "not fully read"
    return "matches"
