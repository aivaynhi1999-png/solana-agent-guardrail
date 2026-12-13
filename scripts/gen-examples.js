#!/usr/bin/env node
// Regenerates examples/ from the scenario library (deterministic output).
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SCENARIOS, DEMO_POLICY } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ex = join(root, "examples");
mkdirSync(ex, { recursive: true });
writeFileSync(join(ex, "policy.json"), JSON.stringify(DEMO_POLICY, null, 2) + "\n");
const pick = (id) => SCENARIOS.find((s) => s.id === id).payload();
const files = {
  "tx-legit-payment.b64": pick("legit_payment"),
  "tx-legit-usdc.b64": pick("legit_usdc"),
  "tx-drain.b64": pick("drain_wallet"),
  "tx-unlimited-approve.b64": pick("unlimited_approve"),
  "tx-set-authority.b64": pick("set_authority"),
  "tx-hidden-instruction.b64": pick("hidden_instruction"),
  "tx-durable-nonce.b64": pick("durable_nonce"),
};
for (const [f, v] of Object.entries(files)) writeFileSync(join(ex, f), v + "\n");
writeFileSync(join(ex, "toolcall-injection.json"), JSON.stringify(pick("prompt_injection"), null, 2) + "\n");
writeFileSync(join(ex, "swap-legit.json"), JSON.stringify(pick("legit_swap"), null, 2) + "\n");
writeFileSync(join(ex, "swap-slippage-bomb.json"), JSON.stringify(pick("slippage_bomb"), null, 2) + "\n");
console.log("examples regenerated: " + (Object.keys(files).length + 4) + " files");
