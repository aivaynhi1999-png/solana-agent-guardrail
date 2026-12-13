import unittest
from dataclasses import replace
from guardrail.engine import Ledger, RiskEngine, WalletState, estimated_fee_lamports, utc_day
from guardrail.intents import Intent
from guardrail.policy import Policy, LAMPORTS_PER_SOL
from tests.helpers import SYS, K0, K1, K2

NOW = 1_797_120_000  # fixed clock -> deterministic tests


def policy(**kw):
    base = dict(max_per_tx_lamports=50_000_000, daily_budget_lamports=100_000_000,
                min_reserve_lamports=10_000_000, allowed_destinations=frozenset({K0, K1}),
                max_tx_per_day=3, cooldown_seconds=0)
    base.update(kw)
    return Policy(**base)


def intent(**kw):
    base = dict(intent_id="i", kind="transfer", destination=K0, amount_lamports=10_000_000)
    base.update(kw)
    return Intent(**base)


STATE = WalletState(K2, LAMPORTS_PER_SOL, NOW)
LED = Ledger(day=utc_day(NOW))


class TestEngine(unittest.TestCase):
    def ev(self, p=None, i=None, s=STATE, l=LED):
        return RiskEngine(p or policy()).evaluate(i or intent(), s, l)

    def test_allow_happy_path(self):
        d = self.ev()
        self.assertTrue(d.allowed)
        self.assertEqual(d.reasons, ())
        self.assertEqual(d.projected_balance_lamports, LAMPORTS_PER_SOL - 10_000_000 - 5_000)

    def test_each_rule(self):
        cases = [
            (policy(kill_switch=True), intent(), "KILL_SWITCH"),
            (None, intent(kind="swap"), "KIND_UNSUPPORTED"),
            (None, intent(destination="bad"), "INVALID_DESTINATION"),
            (None, intent(amount_lamports=0), "INVALID_AMOUNT"),
            (None, intent(priority_fee_micro_lamports=-1), "INVALID_PRIORITY_FEE"),
            (None, intent(destination=K2), "DESTINATION_NOT_ALLOWED"),
            (None, intent(program_id="TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), "PROGRAM_NOT_ALLOWED"),
            (None, intent(amount_lamports=50_000_001), "PER_TX_LIMIT"),
            (None, intent(priority_fee_micro_lamports=50_001), "PRIORITY_FEE_CAP"),
        ]
        for p, i, reason in cases:
            with self.subTest(reason=reason):
                d = self.ev(p, i)
                self.assertFalse(d.allowed)
                self.assertIn(reason, d.reasons)

    def test_daily_budget_and_count(self):
        led = replace(LED, spent_lamports=95_000_000, tx_count=3)
        d = self.ev(i=intent(amount_lamports=10_000_000), l=led)
        self.assertEqual(d.reasons, ("DAILY_BUDGET", "DAILY_TX_COUNT"))

    def test_day_rollover_resets_budget(self):
        old = Ledger(day="2026-01-01", spent_lamports=100_000_000, tx_count=99)
        self.assertTrue(self.ev(l=old).allowed)

    def test_cooldown(self):
        p = policy(cooldown_seconds=60)
        led = replace(LED, last_ts=NOW - 30)
        self.assertIn("COOLDOWN", self.ev(p, l=led).reasons)
        self.assertTrue(self.ev(p, l=replace(LED, last_ts=NOW - 60)).allowed)

    def test_reserve_floor_counts_fees(self):
        bal = 10_000_000 + 10_000_000 + estimated_fee_lamports(0)
        self.assertTrue(self.ev(s=replace(STATE, balance_lamports=bal)).allowed)
        self.assertIn("RESERVE_FLOOR", self.ev(s=replace(STATE, balance_lamports=bal - 1)).reasons)

    def test_priority_fee_pricing(self):
        self.assertEqual(estimated_fee_lamports(1_000), 5_000 + 200)

    def test_commit_only_on_allow(self):
        eng = RiskEngine(policy())
        i = intent()
        d = eng.evaluate(i, STATE, LED)
        led = eng.commit(d, i, STATE, LED)
        self.assertEqual((led.spent_lamports, led.tx_count, led.last_ts), (10_000_000, 1, NOW))
        bad = intent(destination=K2)
        d2 = eng.evaluate(bad, STATE, led)
        self.assertEqual(eng.commit(d2, bad, STATE, led), led)

    def test_determinism(self):
        outs = {self.ev(i=intent(destination=K2, amount_lamports=60_000_000)) for _ in range(100)}
        self.assertEqual(len(outs), 1)

    def test_policy_validation(self):
        with self.assertRaises(ValueError):
            Policy(max_per_tx_lamports=2, daily_budget_lamports=1, min_reserve_lamports=0).validate()
        with self.assertRaises(ValueError):
            Policy(max_per_tx_lamports=1, daily_budget_lamports=1, min_reserve_lamports=-1).validate()
        with self.assertRaises(ValueError):
            Policy.from_dict({"max_per_tx_lamports": 1, "daily_budget_lamports": 1,
                              "min_reserve_lamports": 0, "allowed_destinations": ["nope"]})
        with self.assertRaises(ValueError):
            Policy.from_dict({"max_per_tx_lamports": 1, "daily_budget_lamports": 1,
                              "min_reserve_lamports": 0, "typo_key": 1})


if __name__ == "__main__":
    unittest.main()
