#!/usr/bin/env bash
# Read-only live check against PUBLIC Solana devnet RPC. Never signs or sends anything.
# Usage: scripts/live_smoke.sh [AGENT_PUBKEY] [cluster]
set -euo pipefail
cd "$(dirname "$0")/.."
ADDR="${1:-11111111111111111111111111111111}"
CLUSTER="${2:-devnet}"
OUT="evidence/live_smoke_$(date +%Y%m%d_%H%M%S).json"
mkdir -p evidence
python3 -m guardrail check --cluster "$CLUSTER" --address "$ADDR" \
  --policy examples/policy.json --intents examples/intents.json --audit evidence/live_audit.jsonl | tee "$OUT"
python3 -m guardrail verify-audit evidence/live_audit.jsonl
