"""Spending policy (the agent's 'mandate'). Immutable and validated up front."""
from dataclasses import dataclass, field
from .base58 import is_pubkey

LAMPORTS_PER_SOL = 1_000_000_000
SYSTEM_PROGRAM = "11111111111111111111111111111111"


@dataclass(frozen=True)
class Policy:
    max_per_tx_lamports: int
    daily_budget_lamports: int
    min_reserve_lamports: int
    max_priority_fee_micro_lamports: int = 50_000
    allowed_destinations: frozenset = field(default_factory=frozenset)  # empty = any valid pubkey
    allowed_programs: frozenset = field(default_factory=lambda: frozenset({SYSTEM_PROGRAM}))
    cooldown_seconds: int = 0
    max_tx_per_day: int = 50
    kill_switch: bool = False

    def validate(self) -> None:
        for name in ("max_per_tx_lamports", "daily_budget_lamports", "min_reserve_lamports",
                     "max_priority_fee_micro_lamports", "cooldown_seconds", "max_tx_per_day"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise ValueError("%s must be a non-negative int, got %r" % (name, v))
        if self.max_per_tx_lamports > self.daily_budget_lamports:
            raise ValueError("max_per_tx_lamports cannot exceed daily_budget_lamports")
        for a in self.allowed_destinations | self.allowed_programs:
            if not is_pubkey(a):
                raise ValueError("not a valid Solana pubkey: %r" % a)

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(d) - known
        if unknown:
            raise ValueError("unknown policy keys: %s" % sorted(unknown))
        kw = dict(d)
        for k in ("allowed_destinations", "allowed_programs"):
            if k in kw:
                kw[k] = frozenset(kw[k])
        p = cls(**kw)
        p.validate()
        return p
