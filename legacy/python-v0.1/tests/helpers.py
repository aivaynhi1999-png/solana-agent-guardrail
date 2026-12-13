import json
from guardrail.base58 import b58encode
import hashlib

def key(i):
    return b58encode(hashlib.sha256(("guardrail-example-" + str(i)).encode()).digest())

SYS = "11111111111111111111111111111111"
K0, K1, K2 = key(0), key(1), key(2)


class FakeTransport:
    """Records calls; answers from a dict of method -> result (or callable)."""
    def __init__(self, answers, fail_first=0):
        self.answers, self.calls, self.fail_first = answers, [], fail_first

    def __call__(self, url, payload, timeout):
        body = json.loads(payload)
        self.calls.append(body["method"])
        if self.fail_first > 0:
            self.fail_first -= 1
            raise ConnectionError("simulated network blip")
        ans = self.answers[body["method"]]
        if isinstance(ans, dict) and "error" in ans:
            return {"jsonrpc": "2.0", "id": body["id"], "error": ans["error"]}
        return {"jsonrpc": "2.0", "id": body["id"], "result": ans(body["params"]) if callable(ans) else ans}
