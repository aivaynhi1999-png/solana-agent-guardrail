"""Deterministic risk engine.

evaluate() is a pure function of (policy, intent, wallet state, ledger): same inputs, same
decision, same ordered reasons. No I/O, no clock reads, no randomness.
"""
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Optional, Tuple

from .base58 import is_pubkey
from .intents import Intent, SUPPORTED_KINDS
from .policy import Policy

BASE_FEE_LAMPORTS = 5_000          # Solana base fee per signature
DEFAULT_COMPUTE_UNITS = 200_000    # conservative CU estimate used to price priority fees


def utc_day(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def estimated_fee_lamports(priority_fee_micro_lamports: int) -> int:
    return BASE_FEE_LAMPORTS + (priority_fee_micro_lamports * DEFAULT_COMPUTE_UNITS) // 1_000_000


@dataclass(frozen=True)
class WalletState:
    address: str
    balance_lamports: int
    now_ts: int
    median_priority_fee_micro_lamports: int = 0


@dataclass(frozen=True)
class Ledger:
    day: str
    spent_lamports: int = 0
    tx_count: int = 0
    last_ts: Optional[int] = None

    def rolled(self, now_ts: int) -> "Ledger":
        d = utc_day(now_ts)
        return self if d == self.day else Ledger(day=d, last_ts=self.last_ts)


@dataclass(frozen=True)
class Decision:
    intent_id: str
    allowed: bool
    reasons: Tuple[str, ...]
    fee_lamports: int
    projected_balance_lamports: int


class RiskEngine:
    def __init__(self, policy: Policy):
        policy.validate()
        self.policy = policy

    def evaluate(self, intent: Intent, state: WalletState, ledger: Ledger) -> Decision:
        p = self.policy
        led = ledger.rolled(state.now_ts)
        reasons = []
        amt = intent.amount_lamports
        fee = estimated_fee_lamports(max(0, intent.priority_fee_micro_lamports))

        if p.kill_switch:
            reasons.append("KILL_SWITCH")
        if intent.kind not in SUPPORTED_KINDS:
            reasons.append("KIND_UNSUPPORTED")
        if not is_pubkey(intent.destination):
            reasons.append("INVALID_DESTINATION")
        if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0:
            reasons.append("INVALID_AMOUNT")
            amt = 0
        if intent.priority_fee_micro_lamports < 0:
            reasons.append("INVALID_PRIORITY_FEE")
        if p.allowed_destinations and intent.destination not in p.allowed_destinations:
            reasons.append("DESTINATION_NOT_ALLOWED")
        if intent.program_id not in p.allowed_programs:
            reasons.append("PROGRAM_NOT_ALLOWED")
        if amt > p.max_per_tx_lamports:
            reasons.append("PER_TX_LIMIT")
        if led.spent_lamports + amt > p.daily_budget_lamports:
            reasons.append("DAILY_BUDGET")
        if led.tx_count + 1 > p.max_tx_per_day:
            reasons.append("DAILY_TX_COUNT")
        if p.cooldown_seconds and led.last_ts is not None and state.now_ts - led.last_ts < p.cooldown_seconds:
            reasons.append("COOLDOWN")
        if intent.priority_fee_micro_lamports > p.max_priority_fee_micro_lamports:
            reasons.append("PRIORITY_FEE_CAP")
        projected = state.balance_lamports - amt - fee
        if projected < p.min_reserve_lamports:
            reasons.append("RESERVE_FLOOR")

        return Decision(intent.intent_id, not reasons, tuple(reasons), fee, projected)

    @staticmethod
    def commit(decision: Decision, intent: Intent, state: WalletState, ledger: Ledger) -> Ledger:
        """Return the ledger after an ALLOWED intent. Denied intents leave the ledger unchanged."""
        led = ledger.rolled(state.now_ts)
        if not decision.allowed:
            return led
        return replace(led, spent_lamports=led.spent_lamports + intent.amount_lamports,
                       tx_count=led.tx_count + 1, last_ts=state.now_ts)
