"""Bad numbers must fail closed: NaN, the infinities, bool, text."""

from __future__ import annotations

import math
import unittest
from decimal import Decimal
from fractions import Fraction

from tests import support

from budgetgov import (
    BudgetExceeded,
    CallCap,
    Governor,
    SessionLocked,
    SpendCap,
    TimeCap,
    TokenCap,
    Verdict,
    verify_record,
)

NAN = float("nan")
INF = float("inf")


class CapsRefuseBadNumbers(unittest.TestCase):
    def test_float_caps_refuse_non_finite(self):
        for cap in (SpendCap, TimeCap):
            for bad in (NAN, INF, -INF):
                with self.subTest(cap=cap.__name__, bad=bad):
                    with self.assertRaisesRegex(ValueError, "pass None"):
                        cap(bad)

    def test_int_caps_refuse_non_finite(self):
        # A float of any value is the wrong type for these two.
        for cap in (TokenCap, CallCap):
            for bad in (NAN, INF, -INF):
                with self.subTest(cap=cap.__name__, bad=bad):
                    with self.assertRaises(TypeError):
                        cap(bad)

    def test_every_cap_refuses_bool(self):
        for cap in (TokenCap, TimeCap, CallCap, SpendCap):
            with self.subTest(cap=cap.__name__):
                with self.assertRaises(TypeError):
                    cap(True)

    def test_very_large_int_is_still_a_limit(self):
        self.assertEqual(TokenCap(10 ** 400).limit, 10 ** 400)


class NonFiniteEstimates(unittest.TestCase):
    def _check(self, gov_args, call_args, cap_name):
        path = support.temp_record_path()
        s = Governor(record_path=path, **gov_args).open()
        with self.assertRaises(BudgetExceeded) as cm:
            s.before_call(**call_args)
        self.assertEqual(cm.exception.cap_name, cap_name)
        self.assertTrue(s.is_sealed)
        with self.assertRaises(SessionLocked):
            s.before_call(estimated_tokens=0, estimated_cost_usd=0)
        s.close()
        lines = support.strict_lines(path)
        self.assertEqual(
            [x["kind"] for x in lines], ["opened", "refused", "closed"],
        )
        self.assertIsNone(lines[1]["payload"]["reserved"])
        self.assertEqual(lines[1]["payload"]["non_finite"], ["reserved"])
        self.assertEqual(verify_record(path).verdict, Verdict.HEALTHY)

    def test_spend(self):
        for bad in (NAN, INF, Decimal("NaN"), Decimal("sNaN")):
            with self.subTest(bad=bad):
                self._check(
                    {"spend_cap": SpendCap(1)},
                    {"estimated_cost_usd": bad}, "spend",
                )

    def test_tokens(self):
        for bad in (NAN, INF):
            with self.subTest(bad=bad):
                self._check(
                    {"token_cap": TokenCap(1)},
                    {"estimated_tokens": bad}, "token",
                )


class NonFiniteActuals(unittest.TestCase):
    def _check(self, gov_args, call_args, where):
        path = support.temp_record_path()
        s = Governor(record_path=path, **gov_args).open()
        s.before_call(estimated_tokens=0, estimated_cost_usd=0.1)
        s.after_call(**call_args)
        self.assertTrue(s.is_sealed)
        with self.assertRaises(SessionLocked):
            s.before_call(estimated_tokens=0, estimated_cost_usd=5)
        s.close()
        lines = support.strict_lines(path)
        self.assertEqual(lines[-1]["kind"], "closed")
        self.assertEqual(lines[-1]["payload"]["non_finite"], [where])
        self.assertEqual(verify_record(path).verdict, Verdict.HEALTHY)

    def test_spend(self):
        for bad in (NAN, INF):
            with self.subTest(bad=bad):
                self._check(
                    {"spend_cap": SpendCap(1)},
                    {"actual_cost_usd": bad}, "used.spend",
                )

    def test_tokens(self):
        for bad in (NAN, INF):
            with self.subTest(bad=bad):
                self._check(
                    {"token_cap": TokenCap(1)},
                    {"actual_tokens": bad}, "used.tokens",
                )


class DimensionWithoutCap(unittest.TestCase):
    def test_nan_token_count_does_not_disturb_the_call_counters(self):
        # 0.1.0 raised here after it had already counted the call.
        with Governor(call_cap=CallCap(2)).session() as s:
            s.before_call(estimated_tokens=NAN)
            self.assertEqual(s.reserved["calls"], 1)
            s.after_call(actual_tokens=NAN)
            self.assertFalse(s.is_sealed)
            self.assertEqual(s.used["calls"], 1)
            self.assertEqual(s.reserved["calls"], 0)
            s.before_call()
            s.after_call()
            with self.assertRaises(BudgetExceeded) as cm:
                s.before_call()
            self.assertEqual(cm.exception.cap_name, "call")

    def test_nan_cost_does_not_disturb_a_token_cap(self):
        path = support.temp_record_path()
        gov = Governor(token_cap=TokenCap(100), record_path=path)
        with gov.session() as s:
            s.before_call(estimated_tokens=10, estimated_cost_usd=NAN)
            self.assertEqual(
                s.reserved, {"tokens": 10, "calls": 1, "spend": 0.0},
            )
            s.after_call(actual_tokens=10, actual_cost_usd=NAN)
            self.assertFalse(s.is_sealed)
            self.assertEqual(s.used["tokens"], 10)
        lines = support.strict_lines(path)
        self.assertEqual(
            lines[1]["payload"]["non_finite"], ["estimated_cost_usd"],
        )

    def test_reserved_spend_beyond_the_float_range(self):
        with Governor().session() as s:
            s.before_call(estimated_cost_usd=1.7e308)
            s.before_call(estimated_cost_usd=1.7e308)
            self.assertEqual(s.reserved["spend"], math.inf)


class ArgumentsAreCheckedFirst(unittest.TestCase):
    BAD = (
        (True, TypeError), ("5", TypeError), (b"5", TypeError),
        ([], TypeError), (-1, ValueError), (-INF, ValueError),
        (-10 ** 400, ValueError),
    )

    def test_bad_estimates_change_nothing(self):
        for gov in (Governor(), Governor(TokenCap(9), spend_cap=SpendCap(9))):
            for bad, error in self.BAD:
                for tokens, cost in ((bad, 1), (1, bad)):
                    with self.subTest(tokens=tokens, cost=cost):
                        s = gov.open()
                        with self.assertRaises(error):
                            s.before_call(tokens, cost)
                        self.assertFalse(s.is_sealed)
                        self.assertEqual(
                            s.reserved,
                            {"tokens": 0, "calls": 0, "spend": 0.0},
                        )

    def test_bad_actuals_change_nothing(self):
        for bad, error in self.BAD + ((None, TypeError),):
            for tokens, cost in ((bad, 1), (1, bad)):
                with self.subTest(tokens=tokens, cost=cost):
                    s = Governor(TokenCap(9)).open()
                    ticket = s.before_call(3, 2)
                    with self.assertRaises(error):
                        s.after_call(tokens, cost, reservation=ticket)
                    self.assertEqual(s.used["calls"], 0)
                    self.assertEqual(s.used["tokens"], 0)
                    self.assertEqual(
                        s.reserved, {"tokens": 3, "calls": 1, "spend": 2.0},
                    )
                    s.after_call(1, 1, reservation=ticket)


class IndexOnly:
    """Stands in for an integer scalar of an array library."""

    def __init__(self, value):
        self.value = value

    def __index__(self):
        return self.value


class NumberLikeValues(unittest.TestCase):
    def test_converted_and_recorded(self):
        path = support.temp_record_path()
        gov = Governor(TokenCap(2 ** 60), spend_cap=SpendCap(5),
                       record_path=path)
        with gov.session() as s:
            t = s.before_call(IndexOnly(2 ** 53 + 1), Decimal("0.25"))
            self.assertEqual((t.tokens, t.cost_usd), (2 ** 53 + 1, 0.25))
            s.after_call(IndexOnly(2 ** 53 + 1), Fraction(1, 4))
            self.assertEqual(s.used["tokens"], 2 ** 53 + 1)
            self.assertEqual(s.used["spend"], 0.25)
        payload = support.strict_lines(path)[1]["payload"]
        self.assertEqual(payload["estimated_tokens"], 2 ** 53 + 1)
        self.assertEqual(payload["estimated_cost_usd"], 0.25)

    def test_fraction_of_a_token_is_rounded_up(self):
        with Governor(TokenCap(3)).session() as s:
            t = s.before_call(1.5)
            self.assertEqual(t.tokens, 2)
            with self.assertRaises(BudgetExceeded):
                s.before_call(1.5)


if __name__ == "__main__":
    unittest.main()
