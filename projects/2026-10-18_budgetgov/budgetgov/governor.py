"""The Governor and its Session.

Design points worth stating up front:

- Fail closed. A reservation that the governor cannot evaluate -
  because an estimate is missing against a configured cap, because
  the session is sealed, because a cap would be exceeded - MUST
  refuse the call. The caller cannot override.

- Reservation before action. ``before_call`` must be invoked before
  each outgoing call. If it returns, the call is permitted; if it
  raises, the call MUST NOT be made. ``after_call`` reconciles the
  actuals; it may itself seal the session if an actual overshoots
  the cap (the overshoot is still recorded, and the next reservation
  is refused).

- The seal is one-way. Once a cap trips, the session is locked and
  stays locked. The lab's rule is 'a stop cannot be argued past'.

- Time is a running clock. The time cap is checked on every
  reservation and on every reconciliation against the elapsed time
  since the session's ``start_time`` (a monotonic clock), not the
  wall clock.

- Bad numbers fail closed. NaN counts as plus infinity, so a
  configured cap refuses it. A cap comparison never sees a NaN.

- Thread safety. The session uses an RLock. Two threads that share
  a session may call before_call / after_call concurrently. The
  guard is exact when each after_call hands back the reservation
  that its before_call returned. Without it, overlapping calls may
  be refused too early, but the caps are never held too loosely.

- Zero dependencies. Only the standard library.
"""

from __future__ import annotations

import itertools
import math
import operator
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, Optional, Set, Union

from .caps import CallCap, SpendCap, TimeCap, TokenCap
from .record import _RecordWriter
from .types import BudgetExceeded, Reservation, SessionLocked


# Unique in the process, so a ticket of another session is never
# mistaken for one of this session.
_ticket_ids = itertools.count(1)


def _amount(value: Any, name: str) -> float:
    """Check one estimate or actual and return it as a float.

    Accepts whatever float() accepts except bool and text, for example
    numpy scalars and Decimal. NaN comes back as infinity.
    """
    if isinstance(value, bool) or not (
        hasattr(type(value), "__float__") or hasattr(type(value), "__index__")
    ):
        raise TypeError(name + " must be a number")
    try:
        number = float(value)
    except OverflowError:  # an int beyond the float range
        number = math.inf if value > 0 else -math.inf
    except ValueError:  # a signaling Decimal NaN
        number = math.nan
    if number != number:
        return math.inf
    if number < 0:
        raise ValueError(name + " must be >= 0")
    return number


def _token_amount(value: Any, name: str) -> Union[int, float]:
    """Like _amount, but a whole number: exact for integers, rounded up
    for fractions. Only infinity stays a float."""
    number = _amount(value, name)
    if number == math.inf:
        return number
    try:
        return operator.index(value)
    except TypeError:
        return math.ceil(number)


@dataclass
class _Counters:
    """What was used, and what is held for the calls that are open.

    Both dictionaries map a ticket id to an amount and have one entry
    per open call. They are separate because a call that is settled
    without a ticket gives back the smallest amount of each, and those
    may stem from two different calls. ``tickets`` holds the ids that
    may still be handed back.
    """

    tokens_used: Union[int, float] = 0
    calls_used: int = 0
    spend_used: float = 0.0
    held_tokens: Dict[int, int] = field(default_factory=dict)
    held_spend: Dict[int, float] = field(default_factory=dict)
    tickets: Set[int] = field(default_factory=set)

    @property
    def calls_reserved(self) -> int:
        return len(self.held_tokens)

    @property
    def tokens_reserved(self) -> int:
        return sum(self.held_tokens.values())

    @property
    def spend_reserved(self) -> float:
        try:
            return math.fsum(self.held_spend.values())
        except OverflowError:
            return math.inf

    def hold(self, ticket: Reservation) -> None:
        self.held_tokens[ticket.id] = ticket.tokens
        self.held_spend[ticket.id] = ticket.cost_usd
        self.tickets.add(ticket.id)

    def release(self, ticket: Optional[Reservation]) -> None:
        """Give back what one call holds.

        Without a ticket we cannot know which call finished. The
        smallest amount is never more than that call had reserved, so
        the rest still covers every call that is open. The same goes
        for a ticket whose amount was given back for another call.
        """
        for held in (self.held_tokens, self.held_spend):
            if ticket is not None and ticket.id in held:
                del held[ticket.id]
            else:
                del held[min(held, key=held.__getitem__)]
        if ticket is not None:
            self.tickets.discard(ticket.id)
        if not self.held_tokens:
            self.tickets.clear()


class Governor:
    """A reusable configuration. ``session()`` opens a session."""

    def __init__(
        self,
        token_cap: Optional[TokenCap] = None,
        time_cap: Optional[TimeCap] = None,
        call_cap: Optional[CallCap] = None,
        spend_cap: Optional[SpendCap] = None,
        record_path: Optional[str] = None,
    ) -> None:
        self.token_cap = token_cap
        self.time_cap = time_cap
        self.call_cap = call_cap
        self.spend_cap = spend_cap
        self.record_path = record_path

    @contextmanager
    def session(self, label: str = "") -> Iterator["Session"]:
        s = Session(self, label=label)
        try:
            yield s
        finally:
            s.close()

    def open(self, label: str = "") -> "Session":
        """Open a session without a context manager. The caller MUST
        call ``session.close()`` when done.
        """
        return Session(self, label=label)


class Session:
    """One governed run.

    Methods are all synchronous; a caller with an async loop should
    hold the session on a shared object and call before_call /
    after_call around each await point.
    """

    def __init__(self, gov: Governor, label: str = "") -> None:
        self._gov = gov
        self._label = label
        self._lock = threading.RLock()
        self._counters = _Counters()
        self._writer = _RecordWriter(gov.record_path)
        self._start_monotonic = time.monotonic()
        self._seal: Optional[Dict[str, Any]] = None
        self._writer.write("opened", {
            "label": label,
            "caps": self._cap_snapshot(),
        })

    @property
    def is_sealed(self) -> bool:
        with self._lock:
            return self._seal is not None

    @property
    def seal_reason(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return None if self._seal is None else dict(self._seal)

    @property
    def used(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "tokens": self._counters.tokens_used,
                "calls": self._counters.calls_used,
                "spend": self._counters.spend_used,
                "elapsed": time.monotonic() - self._start_monotonic,
            }

    @property
    def reserved(self) -> Dict[str, Any]:
        """What is held for the calls that are still open."""
        with self._lock:
            return {
                "tokens": self._counters.tokens_reserved,
                "calls": self._counters.calls_reserved,
                "spend": self._counters.spend_reserved,
            }

    def before_call(
        self,
        estimated_tokens: Optional[int] = None,
        estimated_cost_usd: Optional[float] = None,
    ) -> Reservation:
        """Reserve one call against the caps. Raises on refusal.

        Returns the ticket to hand to ``after_call``.

        Fail-closed rules:

        - If a TokenCap is configured and estimated_tokens is None,
          refuse. The caller must declare an estimate; the governor
          does not invent one.
        - Same rule for SpendCap and estimated_cost_usd.
        - CallCap and TimeCap need no caller estimates - the call
          counter adds 1, and the time cap is checked against the
          elapsed clock.
        - Any over-cap tuple refuses.
        - An estimate of NaN or infinity is over any configured cap.
          A dimension without a cap is not affected.

        An estimate that is not a number raises TypeError and a
        negative one ValueError; neither changes the session.

        On refusal the session is sealed and the record gets a
        ``refused`` line naming the first cap that tripped. Order of
        checks: time, call, token, spend - time first because it is
        the only cap that can trip without any caller input, and the
        clearest signal to a caller that the loop is stuck.
        """
        with self._lock:
            if self._seal is not None:
                raise SessionLocked(
                    "session is sealed: " + str(self._seal)
                )

            tokens = (
                None if estimated_tokens is None
                else _token_amount(estimated_tokens, "estimated_tokens")
            )
            cost = (
                None if estimated_cost_usd is None
                else _amount(estimated_cost_usd, "estimated_cost_usd")
            )

            self._check_time_cap()
            self._check_call_cap(adding=1)
            if self._gov.token_cap is not None:
                if tokens is None:
                    self._refuse(
                        "token",
                        self._counters.tokens_used
                            + self._counters.tokens_reserved,
                        self._gov.token_cap.limit,
                        reserved=0,
                        detail="estimated_tokens is required when a "
                               "TokenCap is configured",
                    )
                self._check_token_cap(adding=tokens)
            if self._gov.spend_cap is not None:
                if cost is None:
                    self._refuse(
                        "spend",
                        self._counters.spend_used
                            + self._counters.spend_reserved,
                        self._gov.spend_cap.usd,
                        reserved=0.0,
                        detail="estimated_cost_usd is required when a "
                               "SpendCap is configured",
                    )
                self._check_spend_cap(adding=cost)

            # Reservation accepted. Write it first: if the record
            # cannot be written, the call is not permitted and must
            # not stay booked.
            self._writer.write("reservation", {
                "estimated_tokens": tokens,
                "estimated_cost_usd": cost,
                "used_before": {
                    "tokens": self._counters.tokens_used,
                    "calls": self._counters.calls_used,
                    "spend": self._counters.spend_used,
                },
                "elapsed": time.monotonic() - self._start_monotonic,
            })
            # Infinity gets this far only in a dimension without a
            # cap, where there is no limit to hold it against.
            ticket = Reservation(
                id=next(_ticket_ids),
                tokens=0 if tokens is None or tokens == math.inf else tokens,
                cost_usd=0.0 if cost is None or cost == math.inf else cost,
            )
            self._counters.hold(ticket)
            return ticket

    def after_call(
        self,
        actual_tokens: int = 0,
        actual_cost_usd: float = 0.0,
        reservation: Optional[Reservation] = None,
    ) -> None:
        """Reconcile actuals. If an actual overshoots a cap, the
        session is sealed - the overshot call completed, but the next
        reservation will be refused. An actual of NaN or infinity
        overshoots any configured cap.

        Must be called exactly once per successful before_call. If the
        call failed after before_call returned, pass zeros - the
        reservation still must be released, or its amount stays held
        for the rest of the session.

        ``reservation`` is what before_call returned; exactly that
        reservation is released. One that is unknown or already used
        raises RuntimeError, anything else than a Reservation
        TypeError. Without it, the smallest open token amount
        and the smallest open cost are released: exact when one call is
        open, on the safe side when several are.

        All arguments are checked before any counter changes.
        """
        with self._lock:
            if self._counters.calls_reserved <= 0:
                raise RuntimeError(
                    "after_call without a matching before_call"
                )
            if (
                reservation is not None
                and not isinstance(reservation, Reservation)
            ):
                raise TypeError("reservation must be a Reservation")
            if (
                reservation is not None
                and reservation.id not in self._counters.tickets
            ):
                raise RuntimeError(
                    "reservation is unknown or was already used"
                )
            tokens = _token_amount(actual_tokens, "actual_tokens")
            cost = _amount(actual_cost_usd, "actual_cost_usd")

            # Replace the reservation with the actuals.
            self._counters.release(reservation)
            self._counters.calls_used += 1
            self._counters.tokens_used += tokens
            self._counters.spend_used += cost

            # If an actual overshot a cap, seal now.
            overshoots: Dict[str, Any] = {}
            if (
                self._gov.token_cap is not None
                and self._counters.tokens_used > self._gov.token_cap.limit
            ):
                overshoots["token"] = {
                    "used": self._counters.tokens_used,
                    "cap": self._gov.token_cap.limit,
                }
            if (
                self._gov.spend_cap is not None
                and self._counters.spend_used > self._gov.spend_cap.usd
            ):
                overshoots["spend"] = {
                    "used": self._counters.spend_used,
                    "cap": self._gov.spend_cap.usd,
                }
            if (
                self._gov.call_cap is not None
                and self._counters.calls_used > self._gov.call_cap.limit
            ):
                overshoots["call"] = {
                    "used": self._counters.calls_used,
                    "cap": self._gov.call_cap.limit,
                }
            if (
                self._gov.time_cap is not None
                and (time.monotonic() - self._start_monotonic)
                    > self._gov.time_cap.seconds
            ):
                overshoots["time"] = {
                    "used": time.monotonic() - self._start_monotonic,
                    "cap": self._gov.time_cap.seconds,
                }

            if overshoots:
                # Pick the first cap name in a stable order.
                for name in ("time", "call", "token", "spend"):
                    if name in overshoots:
                        o = overshoots[name]
                        self._seal_now(
                            name, o["used"], o["cap"],
                            detail="actual overshot cap after call",
                        )
                        break

    def close(self) -> None:
        with self._lock:
            if self._writer._fh is None and self._gov.record_path is None:
                return
            self._writer.write("closed", {
                "used": {
                    "tokens": self._counters.tokens_used,
                    "calls": self._counters.calls_used,
                    "spend": self._counters.spend_used,
                    "elapsed": time.monotonic() - self._start_monotonic,
                },
                "sealed": self._seal is not None,
            })
            self._writer.close()

    # ------- internal -------

    def _cap_snapshot(self) -> Dict[str, Any]:
        snap: Dict[str, Any] = {}
        if self._gov.token_cap is not None:
            snap["token"] = self._gov.token_cap.limit
        if self._gov.time_cap is not None:
            snap["time"] = self._gov.time_cap.seconds
        if self._gov.call_cap is not None:
            snap["call"] = self._gov.call_cap.limit
        if self._gov.spend_cap is not None:
            snap["spend"] = self._gov.spend_cap.usd
        return snap

    def _check_time_cap(self) -> None:
        if self._gov.time_cap is None:
            return
        elapsed = time.monotonic() - self._start_monotonic
        if elapsed >= self._gov.time_cap.seconds:
            self._refuse(
                "time", elapsed, self._gov.time_cap.seconds,
                reserved=0.0,
                detail="elapsed exceeds time cap",
            )

    def _check_call_cap(self, adding: int) -> None:
        if self._gov.call_cap is None:
            return
        prospective = (
            self._counters.calls_used
            + self._counters.calls_reserved
            + adding
        )
        if prospective > self._gov.call_cap.limit:
            self._refuse(
                "call",
                self._counters.calls_used + self._counters.calls_reserved,
                self._gov.call_cap.limit,
                reserved=float(adding),
                detail="call cap would be exceeded",
            )

    def _check_token_cap(self, adding: Union[int, float]) -> None:
        assert self._gov.token_cap is not None
        prospective = (
            self._counters.tokens_used
            + self._counters.tokens_reserved
            + adding
        )
        if prospective > self._gov.token_cap.limit:
            self._refuse(
                "token",
                self._counters.tokens_used + self._counters.tokens_reserved,
                self._gov.token_cap.limit,
                reserved=float(adding),
                detail="token cap would be exceeded",
            )

    def _check_spend_cap(self, adding: float) -> None:
        assert self._gov.spend_cap is not None
        prospective = (
            self._counters.spend_used
            + self._counters.spend_reserved
            + adding
        )
        if prospective > self._gov.spend_cap.usd:
            self._refuse(
                "spend",
                self._counters.spend_used + self._counters.spend_reserved,
                self._gov.spend_cap.usd,
                reserved=adding,
                detail="spend cap would be exceeded",
            )

    def _refuse(
        self,
        name: str,
        used: float,
        cap: float,
        reserved: float,
        detail: str,
    ) -> None:
        self._seal_now(name, used, cap, detail=detail, reserved=reserved)
        raise BudgetExceeded(
            cap_name=name, used=used, cap=cap, reserved=reserved,
        )

    def _seal_now(
        self,
        name: str,
        used: float,
        cap: float,
        detail: str,
        reserved: float = 0.0,
    ) -> None:
        if self._seal is not None:
            # Already sealed; keep the first seal.
            return
        self._seal = {
            "cap": name,
            "used": used,
            "cap_limit": cap,
            "reserved": reserved,
            "detail": detail,
            "elapsed": time.monotonic() - self._start_monotonic,
        }
        self._writer.write("refused", dict(self._seal))
