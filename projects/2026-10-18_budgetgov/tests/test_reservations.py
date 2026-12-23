"""What before_call holds, after_call gives back: all of it, and only
its own."""

from __future__ import annotations

import errno
import io
import threading
import unittest
from unittest import mock

from tests import support

from budgetgov import (
    BudgetExceeded,
    CallCap,
    Governor,
    Reservation,
    SpendCap,
    TokenCap,
    Verdict,
    load_record,
    verify_record,
)
from budgetgov._lock import FileLock

NOTHING = {"tokens": 0, "calls": 0, "spend": 0.0}


class UnusedPartIsGivenBack(unittest.TestCase):
    def test_high_estimates_do_not_stop_the_session_early(self):
        with Governor(TokenCap(100000)).session() as s:
            for _ in range(100):
                s.before_call(estimated_tokens=1000)
                s.after_call(actual_tokens=100)
            self.assertEqual(s.used["tokens"], 10000)
            self.assertEqual(s.reserved, NOTHING)

    def test_failed_calls_settled_with_zeros_cost_nothing(self):
        gov = Governor(TokenCap(1000), spend_cap=SpendCap(1.0))
        with gov.session() as s:
            for _ in range(10):
                s.before_call(1000, 1.0)
                s.after_call(0, 0.0)
            self.assertEqual(s.used["tokens"], 0)
            self.assertEqual(s.used["spend"], 0.0)
            self.assertEqual(s.reserved, NOTHING)
            s.before_call(1000, 1.0)

    def test_reserved_money_returns_to_exactly_zero(self):
        with Governor(spend_cap=SpendCap(10)).session() as s:
            tickets = [
                s.before_call(estimated_cost_usd=c) for c in (0.1, 0.2, 0.3)
            ]
            self.assertEqual(s.reserved["spend"], 0.6)
            for t in tickets:
                s.after_call(reservation=t)
            self.assertEqual(s.reserved, NOTHING)


class OverlappingCalls(unittest.TestCase):
    def _third_call(self, with_tickets):
        # The second call reserves 100 and uses 1000. That must not
        # free what the first call still holds.
        s = Governor(TokenCap(2000)).open()
        first = s.before_call(1000)
        second = s.before_call(100)
        s.after_call(1000, **({"reservation": second} if with_tickets else {}))
        with self.assertRaises(BudgetExceeded):
            s.before_call(900)
        self.assertEqual(s.reserved["tokens"], 1000)
        s.after_call(1000, **({"reservation": first} if with_tickets else {}))
        self.assertEqual(s.used["tokens"], 2000)
        self.assertEqual(s.reserved, NOTHING)

    def test_with_tickets(self):
        self._third_call(True)

    def test_without_tickets(self):
        self._third_call(False)

    def test_without_ticket_the_smallest_of_each_is_released(self):
        with Governor().session() as s:
            s.before_call(100, 5.0)
            s.before_call(1000, 1.0)
            s.after_call()
            self.assertEqual(
                s.reserved, {"tokens": 1000, "calls": 1, "spend": 5.0},
            )
            s.after_call()
            self.assertEqual(s.reserved, NOTHING)

    def test_a_ticket_stays_valid_next_to_calls_without_one(self):
        with Governor(TokenCap(10000)).session() as s:
            a = s.before_call(10, 5.0)
            b = s.before_call(1000, 1.0)
            s.before_call(500, 3.0)
            s.after_call(500, 3.0)  # the third call, unnamed
            # a and b are still open and must stay covered.
            self.assertGreaterEqual(s.reserved["tokens"], 1010)
            self.assertGreaterEqual(s.reserved["spend"], 6.0)
            s.after_call(1000, 1.0, reservation=b)
            self.assertGreaterEqual(s.reserved["tokens"], 10)
            self.assertGreaterEqual(s.reserved["spend"], 5.0)
            s.after_call(10, 5.0, reservation=a)
            self.assertEqual(s.reserved, NOTHING)
            self.assertEqual(s.used["tokens"], 1510)

    def test_ten_threads_with_tickets(self):
        gov = Governor(
            TokenCap(10 ** 6), call_cap=CallCap(1000),
            spend_cap=SpendCap(10 ** 6),
        )
        errors = []
        with gov.session() as s:
            def run(n):
                try:
                    for i in range(20):
                        t = s.before_call(100 + n, 1.0)
                        s.after_call(n * i, 0.25, reservation=t)
                except Exception as e:  # noqa: BLE001
                    errors.append(e)

            threads = [
                threading.Thread(target=run, args=(n,)) for n in range(10)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            self.assertEqual(s.reserved, NOTHING)
            self.assertEqual(s.used["calls"], 200)
            self.assertEqual(s.used["tokens"], 45 * 190)
            self.assertEqual(s.used["spend"], 50.0)


class Tickets(unittest.TestCase):
    def test_before_call_returns_a_reservation(self):
        with Governor().session() as s:
            t = s.before_call(7, 0.5)
            self.assertIsInstance(t, Reservation)
            self.assertEqual((t.tokens, t.cost_usd), (7, 0.5))
            empty = s.before_call()
            self.assertEqual((empty.tokens, empty.cost_usd), (0, 0.0))
            self.assertNotEqual(t.id, empty.id)

    def test_used_twice(self):
        with Governor().session() as s:
            used = s.before_call(1)
            s.before_call(2)
            s.after_call(1, reservation=used)
            with self.assertRaises(RuntimeError):
                s.after_call(1, reservation=used)
            self.assertEqual(s.used["calls"], 1)
            self.assertEqual(s.reserved["tokens"], 2)

    def test_of_another_session(self):
        gov = Governor()
        with gov.session() as one, gov.session() as two:
            foreign = one.before_call(1)
            two.before_call(1)
            with self.assertRaises(RuntimeError):
                two.after_call(1, reservation=foreign)
            self.assertEqual(two.reserved["calls"], 1)

    def test_not_a_reservation(self):
        with Governor().session() as s:
            ticket = s.before_call(1)
            for bad in (0, ticket.id, "x", (ticket.id, 1, 0.0)):
                with self.subTest(bad=bad):
                    with self.assertRaises(TypeError):
                        s.after_call(1, 1, bad)
            self.assertEqual(s.used["calls"], 0)
            self.assertEqual(s.reserved["calls"], 1)


class RecordCannotBeWritten(unittest.TestCase):
    def test_nothing_stays_booked_and_no_number_is_skipped(self):
        path = support.temp_record_path()
        s = Governor(TokenCap(10), record_path=path).open()
        with mock.patch("budgetgov.record._LOCK_TIMEOUT", 0.05):
            with FileLock(path, timeout=10.0):
                with self.assertRaises(TimeoutError):
                    s.before_call(10)
        self.assertEqual(s.reserved, NOTHING)
        s.before_call(10)
        s.after_call(10)
        s.close()
        self.assertEqual(verify_record(path).verdict, Verdict.HEALTHY)

    def test_failed_write_does_not_repeat_a_number(self):
        # The file object keeps a line that it could not flush, and
        # writes it together with the next one.
        class FullDisk(io.FileIO):
            full = False

            def write(self, data):
                if self.full:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return super().write(data)

        for failures in (1, 3):
            with self.subTest(failures=failures):
                path = support.temp_record_path()
                raw = FullDisk(path, "ab")
                fh = io.TextIOWrapper(io.BufferedWriter(raw), "utf-8")
                with mock.patch(
                    "budgetgov.record.open", create=True, return_value=fh,
                ):
                    s = Governor(TokenCap(10), record_path=path).open()
                raw.full = True
                for _ in range(failures):
                    with self.assertRaises(OSError):
                        s.before_call(10)
                raw.full = False
                self.assertEqual(s.reserved, NOTHING)
                s.close()
                self.assertEqual(
                    [e.seq for e in load_record(path)],
                    list(range(1, failures + 3)),
                )
                self.assertEqual(verify_record(path).findings, ())


if __name__ == "__main__":
    unittest.main()
