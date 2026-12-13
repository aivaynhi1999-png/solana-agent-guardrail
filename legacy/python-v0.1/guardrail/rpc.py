"""Read-only Solana JSON-RPC adapter.

Only an explicit allowlist of read methods can be called. sendTransaction and every other
state-changing method are refused before any network I/O happens.
"""
import json
import time
import urllib.request
from statistics import median
from typing import Callable, Optional

from .base58 import is_pubkey

CLUSTERS = {
    "devnet": "https://api.devnet.solana.com",
    "testnet": "https://api.testnet.solana.com",
    "mainnet-beta": "https://api.mainnet-beta.solana.com",
}

READ_ONLY_METHODS = frozenset({
    "getHealth", "getVersion", "getSlot", "getBalance", "getAccountInfo",
    "getLatestBlockhash", "getRecentPrioritizationFees", "getSignaturesForAddress",
    "getTransaction", "getMinimumBalanceForRentExemption",
})


class RpcError(Exception):
    pass


def urllib_transport(url: str, payload: bytes, timeout: float) -> dict:
    req = urllib.request.Request(url, data=payload, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "solana-agent-guardrail/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


class ReadOnlyRpc:
    def __init__(self, url: str, transport: Optional[Callable] = None, timeout: float = 10.0,
                 retries: int = 2, backoff: float = 0.5, sleep: Callable = time.sleep):
        self.url = CLUSTERS.get(url, url)
        self.transport = transport or urllib_transport
        self.timeout, self.retries, self.backoff, self.sleep = timeout, retries, backoff, sleep
        self._id = 0

    def call(self, method: str, params: Optional[list] = None):
        if method not in READ_ONLY_METHODS:
            raise PermissionError("method %r is not in the read-only allowlist" % method)
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method,
                              "params": params or []}).encode()
        last = None
        for attempt in range(self.retries + 1):
            try:
                resp = self.transport(self.url, payload, self.timeout)
                if "error" in resp:
                    raise RpcError("%s: %s" % (method, resp["error"]))
                return resp["result"]
            except RpcError:
                raise
            except Exception as e:  # network / decode errors are retried
                last = e
                if attempt < self.retries:
                    self.sleep(self.backoff * (2 ** attempt))
        raise RpcError("%s failed after %d attempts: %s" % (method, self.retries + 1, last))

    def get_slot(self) -> int:
        return int(self.call("getSlot"))

    def get_balance(self, address: str) -> int:
        if not is_pubkey(address):
            raise ValueError("invalid pubkey %r" % address)
        return int(self.call("getBalance", [address])["value"])

    def get_priority_fee_median(self, addresses: Optional[list] = None) -> int:
        rows = self.call("getRecentPrioritizationFees", [addresses] if addresses else [])
        fees = [int(r["prioritizationFee"]) for r in rows or []]
        return int(median(fees)) if fees else 0
