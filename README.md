# Solana Agent Guardrail

**A deterministic, read-only spending guardrail for autonomous Solana agents.**
Before an AI agent is allowed to move funds, every *intent* it produces is checked against a
human-written policy (per-tx cap, daily budget, destination/program allowlists, reserve floor,
priority-fee cap, cooldown, tx-count limit, kill switch). Decisions are pure functions of their
inputs, every decision is written to a hash-chained audit log, and the package **never holds
keys, never signs and never sends a transaction**.

> Status: v0.1, prototype built during Superteam Vietnam's *Build Station: Winter Challenge*.
> Tested offline (27 unit tests) and with live **read-only** calls to the public Solana devnet RPC.
> No mainnet or devnet transaction has been sent by this code.

## Why

Autonomous agents that can spend money need hard limits that do not depend on the model
"behaving". The guardrail sits between the agent's planner and any signer: the planner proposes,
the guardrail disposes, a human owns the policy.

## Architecture

```
                +-------------------+
 AI planner --> |  Intent (JSON)    |  "pay 0.02 SOL to X, prio fee 1000 µlamports/CU"
                +---------+---------+
                          |
     +--------------------v---------------------+       +------------------------------+
     |  RiskEngine.evaluate()  (pure, no I/O)   |<------|  Policy (human-owned JSON)   |
     |  13 ordered rules -> Decision(reasons)   |       +------------------------------+
     +----+------------------------------+------+
          |                              ^
          | Decision                     | WalletState (balance, median prio fee, time)
          v                              |
 +--------+---------+         +----------+-----------------------+
 | AuditLog (JSONL, |         | ReadOnlyRpc (allowlisted methods)|---> public Solana RPC
 | SHA-256 chained) |         | sendTransaction => PermissionError|    (devnet / mainnet-beta)
 +------------------+         +----------------------------------+
          ^
          |   harness.run_dry(): live state in, decisions + simulated balance out
          +-- mode = DRY_RUN_NO_SIGNATURE (nothing is signed or broadcast)
```

| Module | Responsibility |
|---|---|
| `guardrail/policy.py` | Immutable, validated policy (the agent's mandate) |
| `guardrail/intents.py` | What the agent wants to do (`transfer`, `program_call`) |
| `guardrail/engine.py` | Deterministic rule evaluation + ledger (daily budget/count, UTC day rollover) |
| `guardrail/rpc.py` | Read-only JSON-RPC adapter, method allowlist, retry with backoff |
| `guardrail/audit.py` | Tamper-evident hash-chained JSONL log + verifier |
| `guardrail/harness.py` | Dry-run loop: RPC state -> decisions -> simulated balance -> audit |
| `guardrail/base58.py` | Dependency-free Base58 + 32-byte pubkey validation |

### Rules (evaluated in this fixed order; all failing reasons are reported)

`KILL_SWITCH`, `KIND_UNSUPPORTED`, `INVALID_DESTINATION`, `INVALID_AMOUNT`, `INVALID_PRIORITY_FEE`,
`DESTINATION_NOT_ALLOWED`, `PROGRAM_NOT_ALLOWED`, `PER_TX_LIMIT`, `DAILY_BUDGET`, `DAILY_TX_COUNT`,
`COOLDOWN`, `PRIORITY_FEE_CAP`, `RESERVE_FLOOR`.

Fee model used by `RESERVE_FLOOR`: `5,000 lamports base + priority_fee(µlamports/CU) × 200,000 CU / 1,000,000`
(a conservative estimate; real CU usage varies by instruction).

## Quickstart

Requires Python 3.10+; **no third-party dependencies**.

```bash
# 1) offline unit tests (no network)
scripts/run_tests.sh

# 2) live read-only check against public devnet RPC
#    default address = System Program (always exists, holds ~1 lamport)
scripts/live_smoke.sh                       # or: scripts/live_smoke.sh <YOUR_DEVNET_PUBKEY> devnet

# 3) direct CLI
python3 -m guardrail check --cluster devnet --address <PUBKEY> \
  --policy examples/policy.json --intents examples/intents.json --audit audit.jsonl
python3 -m guardrail verify-audit audit.jsonl
```

## Verified results (2026-12-13, UTC+7)

Offline suite (`evidence/unit_tests_output.txt`):

```
----------------------------------------------------------------------
Ran 27 tests in 0.009s

OK
{"ok": true, "records": 1, "first_bad_line": null}
```

Live read-only devnet run (`evidence/live_smoke_20261213_033508.json`, 03:35 UTC+7):
slot `532384348`, address `11111111111111111111111111111111`, balance `1` lamport, median priority fee `0`.
Result: **0 allowed / 5 denied**, every intent denied with `RESERVE_FLOOR` (the wallet is not funded),
plus `DESTINATION_NOT_ALLOWED` and `PRIORITY_FEE_CAP` where expected. Audit chain verified: 5 records, ok.
This is the intended fail-closed behaviour; with a funded devnet wallet the same examples produce
2 allowed / 3 denied (covered by `tests/test_audit_harness.py::test_examples_end_to_end`).

## Example policy

```json
{
  "max_per_tx_lamports": 50000000,
  "daily_budget_lamports": 100000000,
  "min_reserve_lamports": 10000000,
  "max_priority_fee_micro_lamports": 50000,
  "allowed_destinations": [
    "8mKstX3XgY5uHp65rX8rQpnmsLe4rqFT76jUndzD3ZdV",
    "Dprd5tHwjjWr5WND3qvXjf6YtSp3MFGfH3h5QyNjtcB1"
  ],
  "allowed_programs": [
    "11111111111111111111111111111111"
  ],
  "cooldown_seconds": 0,
  "max_tx_per_day": 10,
  "kill_switch": false
}
```

Example destination keys are SHA-256-derived (`guardrail-example-0..2`) with no known owner.

## Roadmap

- Plug a real signer *behind* the guardrail (e.g. a hardware/remote signer) — guardrail output becomes the only path to signing.
- SPL-token intents (USDC transfers) with mint allowlist and per-mint budgets.
- `simulateTransaction` pre-flight (read-only) for program calls.
- Policy diff + human approval workflow; Telegram/X alert on denial spikes.

## Safety & honesty notes

- Read-only by construction: write methods are rejected before any network I/O (tested).
- No keys, seeds or wallets are stored or required.
- Built with AI coding assistance under human direction; all results above are reproducible with the scripts in this repo.

## License

MIT — see `LICENSE`.
