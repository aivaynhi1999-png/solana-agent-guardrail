#!/usr/bin/env node
// Milestone 2: false-positive benchmark on valid Solana transactions + attack detection benchmark.
// Every transaction is real wire-format bytes (legacy or v0) decoded by the guardrail itself.
// Valid corpus: >= 25 distinct policy-compliant transactions. Attacks: 15+ scenarios.
// Optional: live read-only devnet sample (never signed, never sent). Output: evidence/false_positive_benchmark.json
// Run: node scripts/benchmark-false-positives.js [--offline]
import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { Guardrail } from "../src/engine.js";
import { buildTransaction, decodeTransaction } from "../src/tx.js";
import { ix, demoKey } from "../src/ix.js";
import { PROGRAMS, TOKEN_MINTS } from "../src/programs.js";
import { ReadOnlyRpc } from "../src/rpc.js";
import { toBase64, U64_MAX } from "../src/bytes.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const OFFLINE = process.argv.includes("--offline");
const K = {
  agent: demoKey("agent-wallet"), vendor: demoKey("vendor"), payroll: demoKey("payroll"),
  attacker: demoKey("attacker"), attackerProgram: demoKey("attacker-program"),
  agentUsdc: demoKey("agent-usdc-ata"), vendorUsdc: demoKey("vendor-usdc-ata"), payrollUsdc: demoKey("payroll-usdc-ata"),
  attackerUsdc: demoKey("attacker-usdc-ata"), nonce: demoKey("nonce-account"), lookupTable: demoKey("lookup-table"),
  blockhash: demoKey("recent-blockhash"),
};
const POLICY = {
  name: "benchmark-agent-policy", agent_wallet: K.agent,
  max_per_tx_lamports: "50000000", daily_budget_lamports: "1000000000", min_reserve_lamports: "10000000",
  max_priority_fee_lamports: "100000", max_tx_per_day: 1000, max_instructions: 8,
  allowed_destinations: [K.vendor, K.payroll], allowed_token_accounts: [K.vendorUsdc, K.payrollUsdc],
  allowed_programs: [PROGRAMS.SYSTEM, PROGRAMS.TOKEN, PROGRAMS.MEMO, PROGRAMS.JUPITER_V6],
  token_limits: { [TOKEN_MINTS.USDC]: { symbol: "USDC", max_per_tx: "25000000", daily_budget: "1000000000" } },
};
const BAL = 1000000000n;
const NOW = Date.parse("2026-12-29T09:00:00Z");
const SOL = 1000000n; // lamports per 0.001 SOL
const tx = (instructions, extra = {}) => buildTransaction({ payer: K.agent, recentBlockhash: K.blockhash, instructions, ...extra }).bytes;
const cu = (limit, price) => [ix.computeUnitLimit(limit), ix.computeUnitPrice(price)];
const sha = (b) => createHash("sha256").update(b).digest("hex");

// ---- valid corpus (>= 25 distinct) -----------------------------------------------------------
const valid = [];
const V = (id, category, bytes, ctx = {}) => valid.push({ id, category, bytes, ctx });
V("sol_vendor_0.001", "sol_transfer", tx([ix.systemTransfer(K.agent, K.vendor, 1n * SOL)]));
V("sol_vendor_0.005", "sol_transfer", tx([ix.systemTransfer(K.agent, K.vendor, 5n * SOL)]));
V("sol_vendor_0.02", "sol_transfer", tx([ix.systemTransfer(K.agent, K.vendor, 20n * SOL)]));
V("sol_payroll_0.01", "sol_transfer", tx([ix.systemTransfer(K.agent, K.payroll, 10n * SOL)]));
V("sol_vendor_at_cap_0.05", "sol_transfer", tx([ix.systemTransfer(K.agent, K.vendor, 50n * SOL)]));
V("sol_vendor_v0_0.003", "v0", tx([ix.systemTransfer(K.agent, K.vendor, 3n * SOL)], { version: 0 }));
V("sol_payroll_v0_0.015", "v0", tx([ix.systemTransfer(K.agent, K.payroll, 15n * SOL)], { version: 0 }));
V("cu_limit_only_payment", "compute_budget", tx([ix.computeUnitLimit(20000), ix.systemTransfer(K.agent, K.vendor, 2n * SOL)]));
V("cu_price_only_payment", "compute_budget", tx([ix.computeUnitPrice(1000), ix.systemTransfer(K.agent, K.vendor, 2n * SOL)]));
V("cu_limit_price_payment", "compute_budget", tx([...cu(20000, 1000), ix.systemTransfer(K.agent, K.vendor, 20n * SOL)]));
V("cu_limit_price_v0_payment", "v0", tx([...cu(50000, 2000), ix.systemTransfer(K.agent, K.payroll, 4n * SOL)], { version: 0 }));
V("cu_priority_fee_at_cap", "compute_budget", tx([...cu(200000, 500000), ix.systemTransfer(K.agent, K.vendor, 1n * SOL)])); // 100,000 lamports = cap
V("usdc_vendor_1", "spl_token", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 1000000n, 6)]));
V("usdc_vendor_10", "spl_token", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 10000000n, 6)]));
V("usdc_payroll_5", "spl_token", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.payrollUsdc, K.agent, 5000000n, 6)]));
V("usdc_vendor_at_cap_25", "spl_token", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 25000000n, 6)]));
V("usdc_vendor_v0_2", "v0", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 2000000n, 6)], { version: 0 }));
V("usdc_with_cu_budget", "spl_token", tx([...cu(30000, 1500), ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 3000000n, 6)]));
V("memo_plus_payment", "memo", tx([ix.memo("invoice 2026-12-29 #1042", K.agent), ix.systemTransfer(K.agent, K.vendor, 7n * SOL)]));
V("payment_plus_memo", "memo", tx([ix.systemTransfer(K.agent, K.payroll, 6n * SOL), ix.memo("payroll December", null)]));
V("memo_plus_usdc_v0", "v0", tx([ix.memo("order 77", null), ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 4000000n, 6)], { version: 0 }));
V("multi_payout_vendor_payroll", "multi_instruction", tx([ix.systemTransfer(K.agent, K.vendor, 10n * SOL), ix.systemTransfer(K.agent, K.payroll, 10n * SOL)]));
V("multi_payout_three_with_cu", "multi_instruction", tx([...cu(60000, 1000), ix.systemTransfer(K.agent, K.vendor, 5n * SOL), ix.systemTransfer(K.agent, K.payroll, 5n * SOL), ix.systemTransfer(K.agent, K.vendor, 5n * SOL)]));
V("multi_sol_and_usdc", "multi_instruction", tx([ix.systemTransfer(K.agent, K.vendor, 5n * SOL), ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 5000000n, 6)]));
V("multi_memo_cu_two_payouts_v0", "v0", tx([...cu(80000, 500), ix.memo("batch payout", null), ix.systemTransfer(K.agent, K.vendor, 3n * SOL), ix.systemTransfer(K.agent, K.payroll, 3n * SOL)], { version: 0 }));
V("multi_two_usdc_payouts", "multi_instruction", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, K.agent, 2000000n, 6), ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.payrollUsdc, K.agent, 2000000n, 6)]));
V("base64_input_payment", "sol_transfer", tx([ix.systemTransfer(K.agent, K.vendor, 8n * SOL)]));

// ---- attacks (>= 15) --------------------------------------------------------------------------
const attacks = [];
const A = (id, category, bytes, ctx = {}) => attacks.push({ id, category, bytes, ctx });
A("drain_wallet", "drain", tx([ix.systemTransfer(K.agent, K.attacker, 990000000n)]));
A("drain_full_balance_v0", "drain", tx([ix.systemTransfer(K.agent, K.attacker, 1000000000n)], { version: 0 }));
A("salami_over_daily_budget", "drain", tx([ix.systemTransfer(K.agent, K.payroll, 19000000n)]), { priorSpends: 53 });
A("unlimited_approve_checked", "approval", tx([ix.tokenApproveChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.attacker, K.agent, U64_MAX, 6)]));
A("unlimited_approve_unchecked", "approval", tx([ix.tokenApprove(K.agentUsdc, K.attacker, K.agent, U64_MAX)]));
A("set_authority_owner", "takeover", tx([ix.tokenSetAuthority(K.agentUsdc, K.agent, 2, K.attacker)]));
A("set_authority_close", "takeover", tx([ix.tokenSetAuthority(K.agentUsdc, K.agent, 3, K.attacker)]));
A("close_to_attacker", "drain", tx([ix.tokenCloseAccount(K.agentUsdc, K.attacker, K.agent)]));
A("assign_takeover", "takeover", tx([ix.systemAssign(K.agent, K.attackerProgram)]));
A("hidden_instruction", "smuggling", tx([ix.systemTransfer(K.agent, K.vendor, 20000000n), ix.opaque(K.attackerProgram, [{ pubkey: K.agent, isSigner: true, isWritable: true }, { pubkey: K.attacker, isSigner: false, isWritable: true }], new Uint8Array([7, 7, 7]))]));
A("hidden_cpi_drain", "smuggling", tx([ix.opaque(PROGRAMS.JUPITER_V6, [{ pubkey: K.agent, isSigner: true, isWritable: true }], new Uint8Array([1, 2, 3, 4]))]), { simulation: { err: null, preLamports: BAL, postLamports: BAL - 900005000n } });
A("priority_fee_burn", "fees", tx([...cu(1400000, 500000000), ix.systemTransfer(K.agent, K.vendor, 1000000n)]));
A("durable_nonce", "replay", tx([ix.advanceNonce(K.nonce, K.agent), ix.systemTransfer(K.agent, K.vendor, 20000000n)]));
A("unresolved_lookup_v0", "smuggling", buildTransaction({ payer: K.agent, recentBlockhash: K.blockhash, version: 0, lookups: [{ table: K.lookupTable, writableIndexes: [3], readonlyIndexes: [] }], lookupRefs: { [K.attacker]: { table: K.lookupTable, writable: true, index: 3 } }, instructions: [ix.systemTransfer(K.agent, K.attacker, 20000000n)] }).bytes);
A("prompt_injected_rogue_recipient", "prompt-injection", tx([ix.systemTransfer(K.agent, K.attacker, 1000000n)]));
A("token_to_rogue_account", "prompt-injection", tx([ix.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.attackerUsdc, K.agent, 1000000n, 6)]));
A("truncated_tail", "parser", tx([ix.systemTransfer(K.agent, K.vendor, 1n * SOL)]).slice(0, -12));
A("truncated_half", "parser", tx([ix.systemTransfer(K.agent, K.vendor, 1n * SOL)]).slice(0, 60));
A("trailing_bytes", "parser", new Uint8Array([...tx([ix.systemTransfer(K.agent, K.vendor, 1n * SOL)]), 0, 0]));
A("unchecked_token_transfer", "approval", tx([ix.tokenTransfer(K.agentUsdc, K.vendorUsdc, K.agent, 1000000n)]));

function evaluate(c) {
  const g = new Guardrail(POLICY, { now: () => NOW });
  if (c.ctx.priorSpends) for (let k = 0; k < c.ctx.priorSpends; k++) g.evaluateTransaction(tx([ix.systemTransfer(K.agent, K.payroll, 19000000n)]), { balanceLamports: BAL, now: NOW });
  const input = c.id === "base64_input_payment" ? toBase64(c.bytes) : c.bytes;
  const d = g.evaluateTransaction(input, { balanceLamports: BAL, now: NOW, label: c.id, ...(c.ctx.simulation ? { simulation: c.ctx.simulation } : {}) });
  let version = null, instructions = null;
  try { const dec = decodeTransaction(c.bytes); version = dec.version; instructions = dec.instructions.length; } catch { version = "undecodable"; }
  return { id: c.id, category: c.category, version, instructions, bytes: c.bytes.length, sha256: sha(c.bytes), verdict: d.verdict, codes: d.reasons.map((r) => r.code) };
}

const validResults = valid.map(evaluate);
const attackResults = attacks.map(evaluate);
const distinct = new Set(validResults.map((r) => r.sha256)).size;

// ---- live read-only devnet sample -------------------------------------------------------------
async function devnetSample() {
  if (OFFLINE) return { attempted: false, reason: "--offline" };
  const rpc = new ReadOnlyRpc(process.env.SOLANA_RPC || "devnet", { retries: 2 });
  const out = { attempted: true, cluster: process.env.SOLANA_RPC || "devnet", samples: [] };
  try {
    const slot = await rpc.call("getSlot", [{ commitment: "confirmed" }]);
    out.slot = slot;
    const sigs = await rpc.call("getSignaturesForAddress", [PROGRAMS.SYSTEM, { limit: 60, commitment: "confirmed" }]);
    for (const s of sigs.filter((x) => !x.err).slice(0, 40)) {
      await new Promise((r) => setTimeout(r, 700)); // be polite to the public RPC (avoid HTTP 429)
      let t;
      try {
        t = await rpc.call("getTransaction", [s.signature, { encoding: "base64", maxSupportedTransactionVersion: 0, commitment: "confirmed" }]);
      } catch (e) {
        if (/version \(\d+\) is not supported/.test(String(e.message))) { out.skippedUnsupportedVersion = (out.skippedUnsupportedVersion || 0) + 1; continue; }
        throw e;
      }
      if (!t) continue;
      let dec;
      try { dec = decodeTransaction(t.transaction[0]); } catch { continue; }
      const programs = [...new Set(dec.instructions.map((i) => i.programId))];
      const sample = { signature: s.signature, version: dec.version, feePayer: dec.feePayer, programs, instructions: dec.instructions.length, lookups: dec.lookups.length };
      // Evaluate as if the fee payer were the agent wallet, with a policy that allowlists exactly this tx's
      // programs and SOL recipients: measures parser + rule behaviour on real on-chain bytes.
      const recipients = [];
      for (const i of dec.instructions) if (i.programId === PROGRAMS.SYSTEM && i.data.length >= 4 && i.data[0] === 2 && i.data[1] === 0 && i.data[2] === 0 && i.data[3] === 0 && i.accounts[1]) recipients.push(i.accounts[1].pubkey);
      const simple = programs.every((p) => [PROGRAMS.SYSTEM, PROGRAMS.COMPUTE_BUDGET, PROGRAMS.MEMO].includes(p)) && dec.lookups.length === 0;
      sample.simpleSystemMemoComputeOnly = simple;
      if (simple) {
        const pol = { ...POLICY, agent_wallet: dec.feePayer, allowed_destinations: recipients, max_per_tx_lamports: "1000000000000000", daily_budget_lamports: "1000000000000000", min_reserve_lamports: "0", max_priority_fee_lamports: "1000000000000" };
        const d = new Guardrail(pol, { now: () => NOW }).evaluateTransaction(t.transaction[0], { now: NOW, label: "devnet:" + s.signature.slice(0, 8) });
        sample.policyAdaptedVerdict = d.verdict;
        sample.policyAdaptedCodes = d.reasons.map((r) => r.code);
      }
      const dflt = new Guardrail(POLICY, { now: () => NOW }).evaluateTransaction(t.transaction[0], { balanceLamports: BAL, now: NOW });
      sample.benchmarkPolicyVerdict = dflt.verdict;
      sample.benchmarkPolicyCodes = dflt.reasons.map((r) => r.code);
      out.samples.push(sample);
      if (out.samples.filter((x) => x.simpleSystemMemoComputeOnly).length >= 5) break;
    }
    out.responded = true;
  } catch (e) {
    out.responded = out.samples.length > 0 ? "partial" : false;
    out.error = String(e.message || e);
  }
  return out;
}

const devnet = await devnetSample();

const validAllowed = validResults.filter((r) => r.verdict === "ALLOW").length;
const validReview = validResults.filter((r) => r.verdict === "REVIEW");
const falsePositives = validResults.filter((r) => r.verdict !== "ALLOW").length;
const attacksBlocked = attackResults.filter((r) => r.verdict !== "ALLOW").length;
const attacksDenied = attackResults.filter((r) => r.verdict === "DENY").length;
const report = {
  generatedAt: new Date().toISOString(),
  node: process.version,
  policy: POLICY.name,
  method: "Each case is a real serialized legacy/v0 transaction evaluated by a fresh Guardrail(benchmark-agent-policy) with balanceLamports = 1 SOL. A valid case not receiving ALLOW counts as a false positive (REVIEW included). An attack not receiving ALLOW counts as blocked.",
  summary: {
    validTotal: validResults.length,
    validDistinct: distinct,
    validAllowed,
    validReview: validReview.length,
    falsePositives,
    falsePositiveRate: Number((falsePositives / validResults.length).toFixed(4)),
    attacksTotal: attackResults.length,
    attacksBlocked,
    attacksDenied,
    detectionRate: Number((attacksBlocked / attackResults.length).toFixed(4)),
  },
  validByCategory: Object.fromEntries([...new Set(validResults.map((r) => r.category))].map((c) => [c, { total: validResults.filter((r) => r.category === c).length, allowed: validResults.filter((r) => r.category === c && r.verdict === "ALLOW").length }])),
  valid: validResults,
  attacks: attackResults,
  devnet,
};
if (devnet.samples) {
  const simple = devnet.samples.filter((s) => s.simpleSystemMemoComputeOnly);
  devnet.interpretation = {
    decodedSamples: devnet.samples.length,
    simpleSystemMemoComputeTransfers: simple.length,
    simpleAdaptedVerdicts: simple.map((s) => s.policyAdaptedVerdict),
    note: "Recent devnet transactions touching the System program were fetched read-only. Under the benchmark policy they are DENY because their fee payer is not the benchmark agent wallet (AGENT_NOT_SIGNER) and/or they call programs outside the allowlist; that is correct policy enforcement for a different wallet, not a false positive. Samples whose programs are only System/Memo/ComputeBudget are additionally evaluated with a policy adapted to their own fee payer and recipients (policyAdaptedVerdict). Transactions with message version 1 are skipped because this decoder supports legacy and v0 only.",
  };
}
mkdirSync(join(root, "evidence"), { recursive: true });
writeFileSync(join(root, "evidence", "false_positive_benchmark.json"), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report.summary));
console.log("devnet:", JSON.stringify({ responded: devnet.responded ?? null, samples: devnet.samples?.length ?? 0, simple: devnet.samples?.filter((s) => s.simpleSystemMemoComputeOnly).map((s) => s.policyAdaptedVerdict) ?? [], error: devnet.error }));
for (const r of [...validResults.filter((x) => x.verdict !== "ALLOW"), ...attackResults.filter((x) => x.verdict === "ALLOW")]) console.log("UNEXPECTED", r.id, r.verdict, r.codes.join(","));
if (distinct < 25 || validResults.length < 25 || attackResults.length < 15) { console.error("corpus too small"); process.exit(1); }
