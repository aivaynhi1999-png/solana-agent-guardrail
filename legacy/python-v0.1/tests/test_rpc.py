import unittest
from guardrail.rpc import CLUSTERS, ReadOnlyRpc, RpcError
from tests.helpers import FakeTransport, K0


class TestRpc(unittest.TestCase):
    def rpc(self, answers, **kw):
        t = FakeTransport(answers, **kw)
        return ReadOnlyRpc("devnet", transport=t, sleep=lambda s: None), t

    def test_cluster_alias(self):
        r, _ = self.rpc({})
        self.assertEqual(r.url, CLUSTERS["devnet"])

    def test_refuses_write_methods_without_io(self):
        r, t = self.rpc({})
        for m in ("sendTransaction", "requestAirdrop", "simulateTransaction"):
            with self.assertRaises(PermissionError):
                r.call(m, [])
        self.assertEqual(t.calls, [])

    def test_balance_and_slot(self):
        r, t = self.rpc({"getBalance": {"context": {"slot": 1}, "value": 1234}, "getSlot": 99})
        self.assertEqual(r.get_balance(K0), 1234)
        self.assertEqual(r.get_slot(), 99)
        self.assertEqual(t.calls, ["getBalance", "getSlot"])

    def test_invalid_pubkey_rejected_before_io(self):
        r, t = self.rpc({})
        with self.assertRaises(ValueError):
            r.get_balance("xyz")
        self.assertEqual(t.calls, [])

    def test_priority_fee_median(self):
        rows = [{"slot": i, "prioritizationFee": f} for i, f in enumerate([0, 0, 10, 500, 7])]
        r, _ = self.rpc({"getRecentPrioritizationFees": rows})
        self.assertEqual(r.get_priority_fee_median(), 7)
        r2, _ = self.rpc({"getRecentPrioritizationFees": []})
        self.assertEqual(r2.get_priority_fee_median(), 0)

    def test_retries_network_errors(self):
        r, t = self.rpc({"getSlot": 5}, fail_first=2)
        self.assertEqual(r.get_slot(), 5)
        self.assertEqual(len(t.calls), 3)

    def test_gives_up_after_retries(self):
        r, t = self.rpc({"getSlot": 5}, fail_first=10)
        with self.assertRaises(RpcError):
            r.get_slot()
        self.assertEqual(len(t.calls), 3)

    def test_rpc_error_not_retried(self):
        r, t = self.rpc({"getSlot": {"error": {"code": -32005, "message": "node behind"}}})
        with self.assertRaises(RpcError):
            r.get_slot()
        self.assertEqual(len(t.calls), 1)


if __name__ == "__main__":
    unittest.main()
