// LIVE, READ-ONLY checks against public Solana devnet. Nothing is signed or sent.
// Run: npm run test:live   (network required; public RPC may rate-limit)
import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { ReadOnlyRpc } from "../../src/rpc.js";
import { decodeTransaction, buildTransaction } from "../../src/tx.js";
import { Guardrail } from "../../src/engine.js";
import { ix } from "../../src/ix.js";
import { b58encode } from "../../src/base58.js";
import { PROGRAMS } from "../../src/programs.js";
import { K } from "../../src/scenarios.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const rpc = new ReadOnlyRpc(process.env.SOLANA_RPC || "devnet", { retries: 3 });
const evidence = { cluster: process.env.SOLANA_RPC || "devnet", startedAt: new Date().toISOString(), checks: {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let realTxs = [];

test("devnet reachable (getVersion, getSlot)", async () => {
  const v = await rpc.call("getVersion");
  const slot = await rpc.call("getSlot", [{ commitment: "confirmed" }]);
  assert.ok(slot > 0);
  evidence.checks.version = v["solana-core"];
  evidence.checks.slot = slot;
});

test("parser conformance on real recent devnet transactions (base64 decode vs RPC json)", async () => {
  const sigs = await rpc.call("getSignaturesForAddress", [PROGRAMS.MEMO, { limit: 12, commitment: "confirmed" }]);
  let compared = 0, v0 = 0, withLookups = 0;
  for (const s of sigs.filter((x) => !x.err).slice(0, 6)) {
    const b64 = await rpc.call("getTransaction", [s.signature, { encoding: "base64", maxSupportedTransactionVersion: 0, commitment: "confirmed" }]);
    await sleep(150);
    const js = await rpc.call("getTransaction", [s.signature, { encoding: "json", maxSupportedTransactionVersion: 0, commitment: "confirmed" }]);
    await sleep(150);
    if (!b64 || !js) continue;
    const ours = decodeTransaction(b64.transaction[0]);
    const m = js.transaction.message;
    assert.deepEqual(ours.staticKeys, m.accountKeys, s.signature);
    assert.deepEqual([ours.header.numRequiredSignatures, ours.header.numReadonlySigned, ours.header.numReadonlyUnsigned], [m.header.numRequiredSignatures, m.header.numReadonlySignedAccounts, m.header.numReadonlyUnsignedAccounts]);
    assert.equal(ours.recentBlockhash, m.recentBlockhash);
    assert.equal(ours.instructions.length, m.instructions.length);
    ours.instructions.forEach((oi, i) => {
      assert.equal(oi.programIndex, m.instructions[i].programIdIndex);
      assert.deepEqual(oi.accounts.map((a) => a.index), m.instructions[i].accounts);
      assert.equal(b58encode(oi.data), m.instructions[i].data);
    });
    assert.equal(b58encode(ours.signatures[0]), s.signature, "first signature = tx id");
    if (ours.version === 0) v0++;
    if (ours.lookups.length) {
      withLookups++;
      const resolved = await rpc.resolveLookupTables(ours.lookups.map((l) => l.table));
      const full = decodeTransaction(b64.transaction[0], { resolvedLookups: resolved });
      const loaded = [...js.meta.loadedAddresses.writable, ...js.meta.loadedAddresses.readonly];
      assert.deepEqual(full.accountKeys.slice(ours.staticKeys.length), loaded, "ALT resolution matches RPC loadedAddresses");
    }
    realTxs.push({ sig: s.signature, feePayer: ours.feePayer });
    compared++;
  }
  assert.ok(compared >= 3, "compared " + compared);
  evidence.checks.parserConformance = { comparedTransactions: compared, v0, withLookups, signatures: realTxs.map((t) => t.sig) };
});

test("real simulateTransaction hook: guardrail ALLOWs a funded legit transfer and the simulated delta matches decoding", async () => {
  let payer = null, bal = 0n;
  for (const t of realTxs) {
    const b = await rpc.getBalance(t.feePayer);
    await sleep(150);
    if (b > 20000000n) { payer = t.feePayer; bal = b; break; }
  }
  if (!payer) { evidence.checks.simulation = "skipped: no funded fee payer found among sampled txs"; return; }
  const blockhash = await rpc.getLatestBlockhash();
  const policy = { name: "live-devnet", agent_wallet: payer, max_per_tx_lamports: "10000000", daily_budget_lamports: "10000000", min_reserve_lamports: "1000000", allowed_destinations: [K.vendor], allowed_programs: [PROGRAMS.SYSTEM] };
  // Lesson learned live: a 1000-lamport transfer to a brand-new account fails with InsufficientFundsForRent,
  // so we send exactly the rent-exempt minimum for a 0-byte account (queried, not hard-coded).
  const rentMin = BigInt(await rpc.call("getMinimumBalanceForRentExemption", [0]));
  const okTx = buildTransaction({ payer, recentBlockhash: blockhash, instructions: [ix.systemTransfer(payer, K.vendor, rentMin)] }).base64;
  const sim = await rpc.simulate(okTx, payer);
  // and the original 1000-lamport attempt, kept as evidence of the real failure mode
  const tiny = buildTransaction({ payer, recentBlockhash: blockhash, instructions: [ix.systemTransfer(payer, K.vendor, 1000n)] }).base64;
  const simTiny = await rpc.simulate(tiny, payer);
  evidence.checks.simulationTinyTransfer = { err: simTiny.err, verdict: new Guardrail(policy).evaluateTransaction(tiny, { balanceLamports: simTiny.preLamports, simulation: simTiny }).verdict };
  await sleep(150);
  const d = new Guardrail(policy).evaluateTransaction(okTx, { balanceLamports: sim.preLamports, simulation: sim });
  evidence.checks.simulation = { payer, slot: sim.slot, err: sim.err, preLamports: String(sim.preLamports), postLamports: String(sim.postLamports), simulatedOutflow: String(d.summary.simulatedOutflowLamports), decodedOutflow: String(d.summary.solOutflowLamports), fee: String(d.summary.fee.totalLamports), verdict: d.verdict, codes: d.reasons.map((r) => r.code), unitsConsumed: sim.unitsConsumed, transferLamports: String(rentMin) };
  assert.equal(sim.err, null, JSON.stringify(sim.err));
  assert.equal(d.verdict, "ALLOW", JSON.stringify(d.reasons));
  assert.ok(d.summary.simulatedOutflowLamports <= rentMin + d.summary.fee.totalLamports);

  // Over-spend: real simulation fails -> SIMULATION_FAILED (+ caps)
  const tooMuch = buildTransaction({ payer, recentBlockhash: blockhash, instructions: [ix.systemTransfer(payer, K.vendor, bal * 2n)] }).base64;
  const sim2 = await rpc.simulate(tooMuch, payer);
  const d2 = new Guardrail(policy).evaluateTransaction(tooMuch, { balanceLamports: sim2.preLamports, simulation: sim2 });
  evidence.checks.simulationOverspend = { err: sim2.err, verdict: d2.verdict, codes: d2.reasons.map((r) => r.code) };
  assert.ok(sim2.err, "devnet must reject spending 2x the balance");
  assert.equal(d2.verdict, "DENY");
  assert.ok(d2.reasons.some((r) => r.code === "SIMULATION_FAILED"));
});

test("write evidence file", () => {
  evidence.finishedAt = new Date().toISOString();
  mkdirSync(join(root, "evidence"), { recursive: true });
  const f = join(root, "evidence", "live_devnet_latest.json");
  writeFileSync(f, JSON.stringify(evidence, null, 2) + "\n");
  assert.ok(evidence.checks.parserConformance);
});
