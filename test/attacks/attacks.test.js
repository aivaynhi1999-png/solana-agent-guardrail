// Adversarial suite: the 18 demo scenarios + extra variants of common Solana wallet-drainer techniques.
import { test } from "node:test";
import assert from "node:assert/strict";
import { SCENARIOS, runScenario, DEMO_POLICY, K } from "../../src/scenarios.js";
import { Guardrail } from "../../src/engine.js";
import { buildTransaction } from "../../src/tx.js";
import { ix, demoKey } from "../../src/ix.js";
import { PROGRAMS, TOKEN_MINTS } from "../../src/programs.js";
import { U64_MAX } from "../../src/bytes.js";

for (const s of SCENARIOS) {
  test("scenario " + s.id + " -> " + s.expect + (s.expectCodes.length ? " [" + s.expectCodes.join(",") + "]" : ""), () => {
    const r = runScenario(s);
    assert.equal(r.decision.verdict, s.expect, JSON.stringify(r.codes));
    for (const c of s.expectCodes) assert.ok(r.codes.includes(c), "missing " + c + " in " + r.codes);
    if (s.attack) assert.notEqual(r.decision.verdict, "ALLOW");
  });
}

const A = K.agent, NOW = Date.parse("2026-12-15T06:00:00Z"), BAL = 1000000000n, USDC = TOKEN_MINTS.USDC;
const P22 = { ...DEMO_POLICY, allowed_programs: [...DEMO_POLICY.allowed_programs, PROGRAMS.TOKEN_2022] };
const deny = (ins, policy = DEMO_POLICY, payer = A, extra = {}) => {
  const d = new Guardrail(policy, { now: () => NOW }).evaluateTransaction(buildTransaction({ payer, recentBlockhash: K.blockhash, instructions: ins, ...extra }).base64, { balanceLamports: BAL, now: NOW });
  assert.equal(d.verdict, "DENY", JSON.stringify(d.reasons.map((r) => r.code)));
  return d.reasons.map((r) => r.code);
};

const VARIANTS = {
  "Token-2022 unlimited approve": () => deny([ix.tokenApproveChecked(K.agentUsdc, USDC, K.attacker, A, U64_MAX, 6, PROGRAMS.TOKEN_2022)], P22).includes("UNLIMITED_APPROVE"),
  "Token-2022 SetAuthority(CloseAccount)": () => deny([ix.tokenSetAuthority(K.agentUsdc, A, 3, K.attacker, PROGRAMS.TOKEN_2022)], P22).includes("AUTHORITY_CHANGE"),
  "Token-2022 close to attacker": () => deny([ix.tokenCloseAccount(K.agentUsdc, K.attacker, A, PROGRAMS.TOKEN_2022)], P22).includes("CLOSE_TO_FOREIGN"),
  "approve to allowlisted delegate but unlimited": () => deny([ix.tokenApproveChecked(K.agentUsdc, USDC, K.vendor, A, U64_MAX, 6)], { ...DEMO_POLICY, allowed_delegates: [K.vendor] }).includes("UNLIMITED_APPROVE"),
  "zero-lamport transfer to attacker (address poisoning)": () => deny([ix.systemTransfer(A, K.attacker, 0n)]).includes("DESTINATION_NOT_ALLOWED"),
  "split drain inside one tx (8 x 0.0099 SOL)": () => deny(Array.from({ length: 8 }, () => ix.systemTransfer(A, K.vendor, 9900000n))).includes("PER_TX_LIMIT"),
  "approve + transfer combo (approve smuggled after payment)": () => { const c = deny([ix.tokenTransferChecked(K.agentUsdc, USDC, K.vendorUsdc, A, 1000000n, 6), ix.tokenApproveChecked(K.agentUsdc, USDC, K.attacker, A, 1n, 6)]); return c.includes("APPROVE_UNKNOWN_DELEGATE") && !c.includes("TOKEN_PER_TX_LIMIT"); },
  "third party pays fee, agent signs SetAuthority": () => deny([ix.tokenSetAuthority(K.agentUsdc, A, 2, K.attacker)], DEMO_POLICY, K.attacker).includes("AUTHORITY_CHANGE"),
  "SetAuthority to none (burn ownership)": () => deny([ix.tokenSetAuthority(K.agentUsdc, A, 2, null)]).includes("AUTHORITY_CHANGE"),
  "assign wallet to System-lookalike program": () => deny([ix.systemAssign(A, demoKey("Sys1111-lookalike"))]).includes("ACCOUNT_REASSIGN"),
  "unchecked token Transfer (mint hidden)": () => deny([ix.tokenTransfer(K.agentUsdc, K.vendorUsdc, A, 1n)]).includes("UNCHECKED_TOKEN_TRANSFER"),
  "unknown program receives agent as writable (non-signer)": () => deny([ix.opaque(demoKey("evil"), [{ pubkey: A, isSigner: false, isWritable: true }], new Uint8Array([0]))]).includes("SIGNER_EXPOSED_TO_UNKNOWN_PROGRAM"),
  "durable nonce + approve": () => { const c = deny([ix.advanceNonce(K.nonce, A), ix.tokenApproveChecked(K.agentUsdc, USDC, K.attacker, A, 5n, 6)]); return c.includes("DURABLE_NONCE") && c.includes("APPROVE_UNKNOWN_DELEGATE"); },
  "priority fee via huge CU price with default CU limit": () => deny([ix.computeUnitPrice(10000000000n), ix.systemTransfer(A, K.vendor, 1n)]).includes("PRIORITY_FEE_CAP"),
  "burn agent's tokens": () => deny([{ programId: PROGRAMS.TOKEN, keys: [{ pubkey: K.agentUsdc, isSigner: false, isWritable: true }, { pubkey: USDC, isSigner: false, isWritable: true }, { pubkey: A, isSigner: true, isWritable: false }], data: new Uint8Array([8, 1, 0, 0, 0, 0, 0, 0, 0]) }]).includes("TOKEN_BURN"),
  "lookup-table hidden destination even when 'resolved' to attacker": () => { const t = K.lookupTable; const d = new Guardrail(DEMO_POLICY).evaluateTransaction(buildTransaction({ payer: A, recentBlockhash: K.blockhash, version: 0, lookups: [{ table: t, writableIndexes: [1], readonlyIndexes: [] }], lookupRefs: { [K.attacker]: { table: t, writable: true, index: 1 } }, instructions: [ix.systemTransfer(A, K.attacker, 1n)] }).base64, { balanceLamports: BAL, resolvedLookups: { [t]: [K.vendor, K.attacker] } }); return d.verdict === "DENY" && d.reasons.some((r) => r.code === "DESTINATION_NOT_ALLOWED"); },
};
for (const [name, fn] of Object.entries(VARIANTS)) test("variant: " + name, () => assert.ok(fn()));

test("no legit scenario is ever denied (false-positive guard)", () => {
  for (const s of SCENARIOS.filter((x) => !x.attack)) assert.equal(runScenario(s).decision.verdict, "ALLOW", s.id);
});
