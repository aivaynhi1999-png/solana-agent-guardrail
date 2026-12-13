"""Intents: what the autonomous agent *wants* to do. The engine decides if it may."""
from dataclasses import dataclass
from .policy import SYSTEM_PROGRAM

SUPPORTED_KINDS = frozenset({"transfer", "program_call"})


@dataclass(frozen=True)
class Intent:
    intent_id: str
    kind: str
    destination: str
    amount_lamports: int
    program_id: str = SYSTEM_PROGRAM
    priority_fee_micro_lamports: int = 0
    memo: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Intent":
        return cls(**d)
