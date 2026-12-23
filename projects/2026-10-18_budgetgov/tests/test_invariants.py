"""Rules that must hold for any sequence of calls, tried on random ones.

The seeds are fixed, so a failure can be repeated; the seed is part of
the failure message.
"""

from __future__ import annotations

import random
import threading
import unittest

from tests import support

from budgetgov import (
    BudgetExceeded,
    CallCap,
    Governor,
    SpendCap,
    TokenCap,
    verify_record,
)

SEEDS = range(20)
STEPS = 200
LIMIT = 40
VALUES = (
    0, 1, 2, 3, 5, LIMIT - 1, LIMIT, LIMIT + 1,
    float("nan"), float("inf"), -0.0, True,
)
# Mostly small values, or almost every session is over at once.
WEIGHTS = (6, 12, 12, 12, 12, 1, 1, 1, 1, 1, 4, 2)


class RandomCalls(unittest.TestCase):
    def _run(self, seed, tickets):
        """``tickets``: 'all', 'none' or 'some' of the calls use one."""
        rng = random.Random(seed)
        gov = Governor(TokenCap(LIMIT), spend_cap=SpendCap(LIMIT))

        def value():
            return rng.choices(VALUES, WEIGHTS)[0]

        accepted = 0
        s, still_open = gov.open(), []
        for _ in range(STEPS):
            if s.is_sealed and not still_open:
                s = gov.open()
            if len(still_open) < 5 and not s.is_sealed and rng.random() < 0.6:
                tokens, cost = value(), value()
                try:
                    ticket = s.before_call(tokens, cost)
                except BudgetExceeded:
                    self.assertTrue(s.is_sealed)
                    continue
                except TypeError:
                    self.assertTrue(tokens is True or cost is True)
                    continue
                still_open.append(ticket)
                accepted += 1
                # B1, with the reservations as the calls made them.
                self.assertLessEqual(
                    s.used["tokens"] + sum(t.tokens for t in still_open),
                    LIMIT,
                )
                self.assertLessEqual(
                    s.used["spend"] + sum(t.cost_usd for t in still_open),
                    LIMIT,
                )
            elif still_open:
                ticket = still_open[rng.randrange(len(still_open))]
                named = tickets == "all" or (
                    tickets == "some" and rng.random() < 0.5
                )
                try:
                    s.after_call(
                        value(), value(),
                        reservation=ticket if named else None,
                    )
                except TypeError:
                    continue
                still_open.remove(ticket)
            held = s.reserved
            self.assertEqual(held["calls"], len(still_open))
            self.assertGreaterEqual(
                held["tokens"], sum(t.tokens for t in still_open),
            )
            self.assertGreaterEqual(
                held["spend"], sum(t.cost_usd for t in still_open),
            )
            if not still_open:  # B2
                self.assertEqual(
                    held, {"tokens": 0, "calls": 0, "spend": 0.0},
                )
        self.assertGreater(accepted, 20)

    def test_limits_hold(self):
        for tickets in ("all", "none", "some"):
            for seed in SEEDS:
                with self.subTest(seed=seed, tickets=tickets):
                    self._run(seed, tickets)


class RandomRecords(unittest.TestCase):
    def test_records_are_healthy_and_strict_json(self):
        for seed in SEEDS:
            with self.subTest(seed=seed):
                self._run(seed)

    def _run(self, seed):
        rng = random.Random(seed)
        path = support.temp_record_path()
        gov = Governor(TokenCap(LIMIT), None, CallCap(8), None, path)
        errors = []

        def session(plan):
            try:
                with gov.session(label="n" + chr(0xEF) + chr(0x1F600)) as s:
                    for tokens, cost in plan:
                        try:
                            t = s.before_call(tokens, cost)
                        except (BudgetExceeded, TypeError):
                            return
                        s.after_call(0, 0, reservation=t)
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        plans = [
            [(rng.choice(VALUES), rng.choice(VALUES)) for _ in range(6)]
            for _ in range(rng.randint(1, 5))
        ]
        threads = [
            threading.Thread(target=session, args=(p,)) for p in plans
        ]
        at_the_same_time = rng.random() < 0.5
        for t in threads:
            t.start()
            if not at_the_same_time:
                t.join()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(verify_record(path).findings, ())
        ids = {line["session"] for line in support.strict_lines(path)}
        self.assertEqual(len(ids), len(plans))


if __name__ == "__main__":
    unittest.main()
