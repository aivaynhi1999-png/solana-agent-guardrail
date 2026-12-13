// Conformance: our zero-dependency codec vs the official @solana/web3.js + @solana/spl-token encoders.
// devDependencies only; the runtime package has zero dependencies.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { decodeTransaction, buildTransaction } from "../../src/tx.js";
import { decodeInstruction } from "../../src/decode.js";
import { Guardrail } from "../../src/engine.js";
import { ix as our } from "../../src/ix.js";
import { DEMO_POLICY, K } from "../../src/scenarios.js";
import { PROGRAMS, TOKEN_MINTS } from "../../src/programs.js";
import { U64_MAX } from "../../src/bytes.js";

const require = createRequire(import.meta.url);
let w3, spl;
try { w3 = require("@solana/web3.js"); spl = require("@solana/spl-token"); } catch { /* not installed */ }
const T = w3 ? test : test.skip;
const pk = (s) => new w3.PublicKey(s);
const A = K.agent;

function web3Legacy(instructions, payer = A) {
  const tx = new w3.Transaction({ feePayer: pk(payer), recentBlockhash: K.blockhash });
  tx.add(...instructions);
  return { bytes: new Uint8Array(tx.serialize({ requireAllSignatures: false, verifySignatures: false })), tx };
}

function assertSameAsWeb3(bytes) {
  const ours = decodeTransaction(bytes);
  const theirs = w3.Transaction.from(Buffer.from(bytes));
  assert.equal(ours.instructions.length, theirs.instructions.length);
  ours.instructions.forEach((oi, n) => {
    const ti = theirs.instructions[n];
    assert.equal(oi.programId, ti.programId.toBase58());
    assert.deepEqual(oi.accounts.map((a) => [a.pubkey, a.isSigner, a.isWritable]), ti.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]));
    assert.deepEqual(Buffer.from(oi.data), Buffer.from(ti.data));
  });
  assert.equal(ours.feePayer, theirs.feePayer.toBase58());
  assert.equal(ours.recentBlockhash, theirs.recentBlockhash);
  return ours;
}

T("System instructions built by web3.js decode to the same fields", () => {
  const S = w3.SystemProgram;
  const { bytes } = web3Legacy([
    S.transfer({ fromPubkey: pk(A), toPubkey: pk(K.vendor), lamports: 123456789n }),
    S.assign({ accountPubkey: pk(A), programId: pk(K.attackerProgram) }),
    S.createAccount({ fromPubkey: pk(A), newAccountPubkey: pk(K.attacker), lamports: 2039280, space: 165, programId: pk(PROGRAMS.TOKEN) }),
    S.nonceAuthorize({ noncePubkey: pk(K.nonce), authorizedPubkey: pk(A), newAuthorizedPubkey: pk(K.attacker) }),
    S.nonceWithdraw({ noncePubkey: pk(K.nonce), authorizedPubkey: pk(A), toPubkey: pk(K.vendor), lamports: 777 }),
    S.transfer({ fromPubkey: pk(K.payroll), basePubkey: pk(A), toPubkey: pk(K.vendor), lamports: 55, seed: "seed-1", programId: pk(PROGRAMS.SYSTEM) }),
  ]);
  const d = assertSameAsWeb3(bytes).instructions.map((i) => decodeInstruction(i).decoded);
  assert.deepEqual([d[0].type, d[0].lamports, d[0].to], ["transfer", 123456789n, K.vendor]);
  assert.deepEqual([d[1].type, d[1].owner], ["assign", K.attackerProgram]);
  assert.deepEqual([d[2].type, d[2].lamports, d[2].space, d[2].owner], ["createAccount", 2039280n, 165n, PROGRAMS.TOKEN]);
  assert.deepEqual([d[3].type, d[3].newAuthority], ["authorizeNonce", K.attacker]);
  assert.deepEqual([d[4].type, d[4].lamports, d[4].to], ["withdrawNonce", 777n, K.vendor]);
  assert.deepEqual([d[5].type, d[5].lamports, d[5].base, d[5].to], ["transferWithSeed", 55n, A, K.vendor]);
});

T("nonce advance + compute budget built by web3.js", () => {
  const { bytes } = web3Legacy([
    w3.SystemProgram.nonceAdvance({ noncePubkey: pk(K.nonce), authorizedPubkey: pk(A) }),
    w3.ComputeBudgetProgram.setComputeUnitLimit({ units: 300000 }),
    w3.ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 25000n }),
  ]);
  const d = assertSameAsWeb3(bytes).instructions.map((i) => decodeInstruction(i).decoded);
  assert.equal(d[0].type, "advanceNonce");
  assert.deepEqual([d[1].type, d[1].units], ["setComputeUnitLimit", 300000]);
  assert.deepEqual([d[2].type, d[2].microLamports], ["setComputeUnitPrice", 25000n]);
  const g = new Guardrail(DEMO_POLICY).evaluateTransaction(bytes, { balanceLamports: 1000000000n });
  assert.ok(g.reasons.some((r) => r.code === "DURABLE_NONCE"));
  assert.equal(g.summary.fee.priorityLamports, 7500n);
});

T("Stake authorize built by web3.js is flagged as AUTHORITY_CHANGE", () => {
  const t = w3.StakeProgram.authorize({ stakePubkey: pk(demo("stake")), authorizedPubkey: pk(A), newAuthorizedPubkey: pk(K.attacker), stakeAuthorizationType: w3.StakeAuthorizationLayout.Withdrawer });
  const { bytes } = web3Legacy([t]);
  assertSameAsWeb3(bytes);
  const g = new Guardrail({ ...DEMO_POLICY, allowed_programs: [...DEMO_POLICY.allowed_programs, PROGRAMS.STAKE] }).evaluateTransaction(bytes, { balanceLamports: 1000000000n });
  assert.deepEqual(g.reasons.map((r) => r.code), ["AUTHORITY_CHANGE"]);
});

function demo(l) { return K[l] || require("node:crypto") && pkFromLabel(l); }
function pkFromLabel(l) { return new w3.PublicKey(require("node:crypto").createHash("sha256").update("conf/" + l).digest()).toBase58(); }

T("SPL Token + Token-2022 instructions built by @solana/spl-token decode identically", () => {
  for (const prog of [PROGRAMS.TOKEN, PROGRAMS.TOKEN_2022]) {
    const P = pk(prog);
    const { bytes } = web3Legacy([
      spl.createTransferCheckedInstruction(pk(K.agentUsdc), pk(TOKEN_MINTS.USDC), pk(K.vendorUsdc), pk(A), 10000000n, 6, [], P),
      spl.createTransferInstruction(pk(K.agentUsdc), pk(K.vendorUsdc), pk(A), 5n, [], P),
      spl.createApproveCheckedInstruction(pk(K.agentUsdc), pk(TOKEN_MINTS.USDC), pk(K.attacker), pk(A), U64_MAX, 6, [], P),
      spl.createApproveInstruction(pk(K.agentUsdc), pk(K.attacker), pk(A), 9n, [], P),
      spl.createSetAuthorityInstruction(pk(K.agentUsdc), pk(A), spl.AuthorityType.AccountOwner, pk(K.attacker), [], P),
      spl.createSetAuthorityInstruction(pk(K.agentUsdc), pk(A), spl.AuthorityType.CloseAccount, null, [], P),
      spl.createCloseAccountInstruction(pk(K.agentUsdc), pk(K.attacker), pk(A), [], P),
      spl.createBurnCheckedInstruction(pk(K.agentUsdc), pk(TOKEN_MINTS.USDC), pk(A), 3n, 6, [], P),
    ]);
    const d = assertSameAsWeb3(bytes).instructions.map((i) => decodeInstruction(i).decoded);
    assert.deepEqual([d[0].type, d[0].checked, d[0].amount, d[0].mint, d[0].destination, d[0].authority], ["transfer", true, 10000000n, TOKEN_MINTS.USDC, K.vendorUsdc, A]);
    assert.deepEqual([d[1].type, d[1].amount, d[1].mint], ["transfer", 5n, null]);
    assert.deepEqual([d[2].type, d[2].amount, d[2].delegate], ["approve", U64_MAX, K.attacker]);
    assert.deepEqual([d[3].type, d[3].amount, d[3].delegate], ["approve", 9n, K.attacker]);
    assert.deepEqual([d[4].type, d[4].authorityType, d[4].newAuthority], ["setAuthority", "AccountOwner", K.attacker]);
    assert.deepEqual([d[5].type, d[5].authorityType, d[5].newAuthority], ["setAuthority", "CloseAccount", null]);
    assert.deepEqual([d[6].type, d[6].destination], ["closeAccount", K.attacker]);
    assert.deepEqual([d[7].type, d[7].amount, d[7].mint], ["burn", 3n, TOKEN_MINTS.USDC]);
    const codes = new Guardrail({ ...DEMO_POLICY, allowed_programs: [...DEMO_POLICY.allowed_programs, PROGRAMS.TOKEN_2022] }).evaluateTransaction(bytes, { balanceLamports: 1000000000n }).reasons.map((r) => r.code);
    for (const c of ["UNCHECKED_TOKEN_TRANSFER", "UNLIMITED_APPROVE", "APPROVE_UNKNOWN_DELEGATE", "UNCHECKED_APPROVE", "AUTHORITY_CHANGE", "CLOSE_TO_FOREIGN", "TOKEN_BURN"]) assert.ok(codes.includes(c), prog + " missing " + c);
  }
});

T("v0 transaction with address lookup table compiled by web3.js (MessageV0)", () => {
  const table = new w3.AddressLookupTableAccount({ key: pk(K.lookupTable), state: { deactivationSlot: 18446744073709551615n, lastExtendedSlot: 0, lastExtendedSlotStartIndex: 0, authority: undefined, addresses: [pk(K.payroll), pk(K.vendor), pk(K.attacker)] } });
  const msg = w3.MessageV0.compile({ payerKey: pk(A), recentBlockhash: K.blockhash, addressLookupTableAccounts: [table], instructions: [
    w3.SystemProgram.transfer({ fromPubkey: pk(A), toPubkey: pk(K.vendor), lamports: 1000 }),
    w3.SystemProgram.transfer({ fromPubkey: pk(A), toPubkey: pk(K.attacker), lamports: 2000 }),
  ] });
  const bytes = new w3.VersionedTransaction(msg).serialize();
  const ours = decodeTransaction(bytes, { resolvedLookups: { [K.lookupTable]: [K.payroll, K.vendor, K.attacker] } });
  const keys = msg.getAccountKeys({ addressLookupTableAccounts: [table] });
  assert.equal(ours.version, 0);
  assert.equal(ours.accountKeys.length, keys.length);
  ours.accountKeys.forEach((k, i) => {
    assert.equal(k, keys.get(i).toBase58());
    assert.equal(ours.instructions.flatMap((x) => x.accounts).filter((a) => a.index === i).every((a) => a.isWritable === msg.isAccountWritable(i)), true);
  });
  const g = new Guardrail(DEMO_POLICY).evaluateTransaction(bytes, { balanceLamports: 1000000000n, resolvedLookups: { [K.lookupTable]: [K.payroll, K.vendor, K.attacker] } });
  assert.deepEqual(g.reasons.map((r) => r.code), ["DESTINATION_NOT_ALLOWED"]);
  const un = new Guardrail(DEMO_POLICY).evaluateTransaction(bytes, { balanceLamports: 1000000000n });
  assert.ok(un.reasons.some((r) => r.code === "LOOKUP_UNRESOLVED"));
});

T("reverse direction: web3.js deserializes every tx our builder produces (legacy + v0)", async () => {
  const { SCENARIOS } = await import("../../src/scenarios.js");
  let n = 0;
  for (const s of SCENARIOS) {
    if (!s.payload) continue;
    const p = s.payload();
    if (typeof p !== "string" || s.id === "malformed_tx") continue;
    const bytes = Buffer.from(p, "base64");
    const vt = w3.VersionedTransaction.deserialize(bytes);
    const ours = decodeTransaction(p);
    assert.equal(vt.message.compiledInstructions.length, ours.instructions.length, s.id);
    vt.message.compiledInstructions.forEach((ci, i) => {
      assert.equal(ci.programIdIndex, ours.instructions[i].programIndex);
      assert.deepEqual(ci.accountKeyIndexes, ours.instructions[i].accounts.map((a) => a.index));
      assert.deepEqual(Buffer.from(ci.data), Buffer.from(ours.instructions[i].data));
    });
    if (ours.version === "legacy") assertSameAsWeb3(new Uint8Array(bytes));
    n++;
  }
  assert.ok(n >= 12, "checked " + n + " scenario txs");
  const extra = buildTransaction({ payer: A, recentBlockhash: K.blockhash, instructions: [our.memo("hello", A), our.tokenTransferChecked(K.agentUsdc, TOKEN_MINTS.USDC, K.vendorUsdc, A, 1n, 6)] });
  assertSameAsWeb3(extra.bytes);
});
