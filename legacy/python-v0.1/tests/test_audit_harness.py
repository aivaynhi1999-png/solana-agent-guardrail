import json
import os
import tempfile
import unittest

from guardrail.__main__ import main
from guardrail.audit import AuditLog, verify_chain
from guardrail.harness import MODE, run_dry
from guardrail.intents import Intent
from guardrail.policy import Policy
from guardrail.rpc import ReadOnlyRpc
from tests.helpers import FakeTransport, K0, K1, K2

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_797_120_000


def load_examples():
    with open(os.path.join(HERE, "examples", "policy.json")) as f:
        p = Policy.from_dict(json.load(f))
    with open(os.path.join(HERE, "examples", "intents.json")) as f:
        i = [Intent.from_dict(x) for x in json.load(f)]
    return p, i


def fake_rpc(balance=1_000_000_000):
    t = FakeTransport({"getSlot": 42, "getBalance": {"context": {"slot": 42}, "value": balance},
                       "getRecentPrioritizationFees": [{"slot": 1, "prioritizationFee": 0}]})
    return ReadOnlyRpc("devnet", transport=t, sleep=lambda s: None), t


class TestAudit(unittest.TestCase):
    def test_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            log = AuditLog(p)
            for n in range(5):
                log.append({"n": n})
            self.assertEqual(verify_chain(p), (True, 5, None))
            AuditLog(p).append({"n": 5})  # reopen continues the chain
            self.assertEqual(verify_chain(p), (True, 6, None))
            with open(p) as f:
                lines = f.read().splitlines()
            lines[2] = lines[2].replace('"n":2', '"n":7')
            with open(p, "w") as f:
                f.write("\n".join(lines) + "\n")
            self.assertEqual(verify_chain(p), (False, 2, 3))


class TestHarness(unittest.TestCase):
    def test_examples_end_to_end(self):
        p, intents = load_examples()
        rpc, t = fake_rpc()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            rep = run_dry(p, intents, rpc, K2, path, now_ts=NOW, cluster="devnet")
            self.assertEqual(rep["mode"], MODE)
            got = {x["id"]: (x["allowed"], tuple(x["reasons"])) for x in rep["decisions"]}
            self.assertEqual(got, {
                "pay-research-api": (True, ()),
                "pay-subagent": (True, ()),
                "over-daily-budget": (False, ("DAILY_BUDGET",)),
                "unknown-destination": (False, ("DESTINATION_NOT_ALLOWED",)),
                "fee-spike": (False, ("PRIORITY_FEE_CAP",)),
            })
            self.assertEqual(rep["ledger"]["spent_lamports"], 60_000_000)
            # 20M + 40M principal, fees 5_000+200 and 5_000
            self.assertEqual(rep["simulated_end_balance_lamports"], 1_000_000_000 - 60_000_000 - 10_200)
            self.assertEqual(verify_chain(path), (True, 5, None))
            self.assertNotIn("sendTransaction", t.calls)

    def test_unfunded_wallet_denies_everything(self):
        p, intents = load_examples()
        rpc, _ = fake_rpc(balance=0)
        with tempfile.TemporaryDirectory() as d:
            rep = run_dry(p, intents, rpc, K2, os.path.join(d, "a.jsonl"), now_ts=NOW)
            self.assertEqual(rep["allowed"], 0)
            self.assertTrue(all("RESERVE_FLOOR" in x["reasons"] for x in rep["decisions"]))

    def test_deterministic_reports(self):
        p, intents = load_examples()
        reps = []
        for _ in range(2):
            rpc, _ = fake_rpc()
            with tempfile.TemporaryDirectory() as d:
                reps.append(run_dry(p, intents, rpc, K2, os.path.join(d, "a.jsonl"), now_ts=NOW))
        self.assertEqual(reps[0], reps[1])

    def test_cli_verify_audit(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.jsonl")
            AuditLog(path).append({"x": 1})
            self.assertEqual(main(["verify-audit", path]), 0)


if __name__ == "__main__":
    unittest.main()
