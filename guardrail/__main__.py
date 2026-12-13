"""CLI: python -m guardrail check|verify-audit"""
import argparse
import json
import sys

from .audit import verify_chain
from .harness import run_dry
from .intents import Intent
from .policy import Policy
from .rpc import CLUSTERS, ReadOnlyRpc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="guardrail", description="Read-only dry-run guardrail for Solana agents")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="evaluate intents against a policy using live read-only RPC state")
    c.add_argument("--cluster", default="devnet", help="devnet|testnet|mainnet-beta or an RPC URL")
    c.add_argument("--address", required=True, help="agent wallet public key (read-only)")
    c.add_argument("--policy", required=True)
    c.add_argument("--intents", required=True)
    c.add_argument("--audit", default="audit.jsonl")
    v = sub.add_parser("verify-audit", help="verify the hash chain of an audit log")
    v.add_argument("path")
    a = ap.parse_args(argv)

    if a.cmd == "verify-audit":
        ok, n, bad = verify_chain(a.path)
        print(json.dumps({"ok": ok, "records": n, "first_bad_line": bad}))
        return 0 if ok else 1

    with open(a.policy) as f:
        policy = Policy.from_dict(json.load(f))
    with open(a.intents) as f:
        intents = [Intent.from_dict(x) for x in json.load(f)]
    rpc = ReadOnlyRpc(a.cluster)
    report = run_dry(policy, intents, rpc, a.address, a.audit, cluster=a.cluster if a.cluster in CLUSTERS else "custom")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
