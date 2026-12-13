"""Dry-run execution harness: live read-only state in, policy decisions + audit log out.

Nothing is signed or broadcast. Each allowed intent only updates a *simulated* balance and ledger.
"""
import time
from dataclasses import asdict, replace
from typing import Iterable, Optional

from .audit import AuditLog
from .engine import Ledger, RiskEngine, WalletState, utc_day
from .intents import Intent
from .policy import Policy

MODE = "DRY_RUN_NO_SIGNATURE"


def run_dry(policy: Policy, intents: Iterable[Intent], rpc, address: str, audit_path: str,
            now_ts: Optional[int] = None, ledger: Optional[Ledger] = None, cluster: str = "") -> dict:
    engine = RiskEngine(policy)
    now = int(now_ts if now_ts is not None else time.time())
    slot = rpc.get_slot()
    balance = rpc.get_balance(address)
    prio = rpc.get_priority_fee_median()
    state = WalletState(address, balance, now, prio)
    led = ledger or Ledger(day=utc_day(now))
    log = AuditLog(audit_path)
    results = []
    for i, intent in enumerate(intents):
        st = replace(state, now_ts=now + i)  # deterministic 1s spacing between intents
        d = engine.evaluate(intent, st, led)
        led = engine.commit(d, intent, st, led)
        if d.allowed:
            state = replace(state, balance_lamports=d.projected_balance_lamports)
        rec = {"mode": MODE, "cluster": cluster, "slot": slot, "address": address,
               "intent": asdict(intent), "decision": asdict(d)}
        log.append(rec)
        results.append(d)
    return {
        "mode": MODE, "cluster": cluster, "slot": slot, "address": address,
        "start_balance_lamports": balance, "simulated_end_balance_lamports": state.balance_lamports,
        "median_priority_fee_micro_lamports": prio,
        "allowed": sum(r.allowed for r in results), "denied": sum(not r.allowed for r in results),
        "decisions": [{"id": r.intent_id, "allowed": r.allowed, "reasons": list(r.reasons)} for r in results],
        "ledger": asdict(led), "audit_head": log.prev,
    }
