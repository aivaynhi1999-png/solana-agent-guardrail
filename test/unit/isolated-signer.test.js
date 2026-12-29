// Isolated signer: hash-bound, non-bypassable signing boundary (node:crypto Ed25519, zero external deps).
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, verify as edVerify, createPublicKey, createHash } from "node:crypto";
import { IsolatedSigner, agentHandle } from "../../src/isolated-signer.js";
import { AuditLog, verifyAudit } from "../../src/audit.js";
import { buildTransaction, decodeTransaction } from "../../src/tx.js";
import { ix, demoKey } from "../../src/ix.js";
import { b58encode, b58decode } from "../../src/base58.js";
import { PROGRAMS, TOKEN_MINTS } from "../../src/programs.js";

const vendor = demoKey("vendor");
const payroll = demoKey("payroll");
const attacker = demoKey("attacker");
const blockhash = demoKey("recent-blockhash");
const NOW = Date.parse("2026-12-29T09:00:00Z");

function setup() {
  const keyPair = generateKeyPairSync("ed25519");
  const der = keyPair.publicKey.export({ type: "spki", format: "der" });
  const me = b58encode(new Uint8Array(der.subarray(der.length - 32)));
  const policy = {
    name: "isolated-signer-test-policy", agent_wallet: me,
    max_per_tx_lamports: "50000000", daily_budget_lamports: "100000000", min_reserve_lamports: "10000000",
    max_priority_fee_lamports: "100000", allowed_destinations: [vendor, payroll],
    allowed_programs: [PROGRAMS.SYSTEM, PROGRAMS.TOKEN, PROGRAMS.MEMO],
    token_limits: { [TOKEN_MINTS.USDC]: { symbol: "USDC", max_per_tx: "25000000", daily_budget: "100000000" } },
  };
  const audit = new AuditLog();
  const signer = new IsolatedSigner({ keyPair, policy, audit });
  return { signer, agent: agentHandle(signer), me, audit, policy, keyPair };
}
const mk = (payer, instructions, extra = {}) => buildTransaction({ payer, recentBlockhash: blockhash, instructions, ...extra }).bytes;
const ctx = { balanceLamports: 1000000000n, now: NOW };
const sha = (b) => createHash("sha256").update(b).digest("hex");

test("(a) valid payment is ALLOWed and signed with a verifiable Ed25519 signature over the exact inspected message bytes", () => {
  const { signer, agent, me, keyPair } = setup();
  const raw = mk(me, [ix.computeUnitLimit(20000), ix.computeUnitPrice(1000), ix.systemTransfer(me, vendor, 20000000n)]);
  const r = agent.signTransaction(raw, { ...ctx, label: "legit_payment" });
  assert.equal(r.verdict, "ALLOW");
  assert.equal(r.signed, true);
  const decoded = decodeTransaction(raw);
  assert.equal(r.txDigestSha256, sha(decoded.messageBytes), "digest is SHA-256 of the exact message bytes");
  assert.equal(r.signatureBytes.length, 64);
  assert.ok(edVerify(null, decoded.messageBytes, keyPair.publicKey, r.signatureBytes), "node:crypto verifies signature over inspected message");
  const signed = decodeTransaction(r.signedTransaction);
  assert.deepEqual(signed.messageBytes, decoded.messageBytes, "signed transaction carries the identical message bytes");
  assert.deepEqual(signed.signatures[0], r.signatureBytes);
  assert.equal(signer.verifySigned(r.signedTransaction, r.txDigestSha256).ok, true);
  assert.equal(signer.verifySigned(r.signedTransactionBase64, r.txDigestSha256).ok, true);
  assert.equal(signer.signedCount, 1);
});

test("(a2) SPL Token TransferChecked payment is signed; v0 transaction is signed", () => {
  const { agent, me } = setup();
  const src = demoKey("agent-usdc-ata"), dst = demoKey("vendor-usdc-ata");
  const pol = null; void pol;
  // token destination must be allowlisted: use a fresh signer with that allowlist
  const keyPair = generateKeyPairSync("ed25519");
  const der = keyPair.publicKey.export({ type: "spki", format: "der" });
  const me2 = b58encode(new Uint8Array(der.subarray(der.length - 32)));
  const s2 = new IsolatedSigner({ keyPair, policy: { agent_wallet: me2, max_per_tx_lamports: "50000000", daily_budget_lamports: "100000000", allowed_destinations: [vendor], allowed_token_accounts: [dst], allowed_programs: [PROGRAMS.SYSTEM, PROGRAMS.TOKEN], token_limits: { [TOKEN_MINTS.USDC]: { max_per_tx: "25000000", daily_budget: "100000000" } } } });
  const tok = s2.signTransaction(mk(me2, [ix.tokenTransferChecked(src, TOKEN_MINTS.USDC, dst, me2, 10000000n, 6)]), ctx);
  assert.equal(tok.signed, true, JSON.stringify(tok.reasons));
  assert.equal(s2.verifySigned(tok.signedTransaction, tok.txDigestSha256).ok, true);
  const v0 = agent.signTransaction(mk(me, [ix.systemTransfer(me, payroll, 5000000n)], { version: 0 }), ctx);
  assert.equal(v0.signed, true, JSON.stringify(v0.reasons));
  assert.equal(decodeTransaction(v0.signedTransaction).version, 0);
  assert.equal(agent.verifySigned(v0.signedTransaction, v0.txDigestSha256).ok, true);
});

test("(b) attack transactions are denied and NEVER signed", () => {
  const { signer, agent, me, audit } = setup();
  const attacks = {
    drain_wallet: mk(me, [ix.systemTransfer(me, attacker, 990000000n)]),
    unlimited_approve: mk(me, [ix.tokenApproveChecked(demoKey("agent-usdc-ata"), TOKEN_MINTS.USDC, attacker, me, (1n << 64n) - 1n, 6)]),
    set_authority: mk(me, [ix.tokenSetAuthority(demoKey("agent-usdc-ata"), me, 2, attacker)]),
    hidden_instruction: mk(me, [ix.systemTransfer(me, vendor, 20000000n), ix.opaque(demoKey("attacker-program"), [{ pubkey: me, isSigner: true, isWritable: true }], new Uint8Array([7, 7, 7]))]),
    priority_fee_burn: mk(me, [ix.computeUnitLimit(1400000), ix.computeUnitPrice(500000000), ix.systemTransfer(me, vendor, 1000000n)]),
    rogue_recipient: mk(me, [ix.systemTransfer(me, attacker, 1000000n)]),
    truncated: mk(me, [ix.systemTransfer(me, vendor, 1000000n)]).slice(0, 80),
    garbage: new Uint8Array([1, 2, 3]),
  };
  for (const [id, raw] of Object.entries(attacks)) {
    const r = agent.signTransaction(raw, { ...ctx, label: id });
    assert.equal(r.signed, false, id);
    assert.notEqual(r.verdict, "ALLOW", id);
    assert.equal(r.signature, null, id);
    assert.equal(r.signedTransaction, null, id);
  }
  assert.equal(agent.signTransaction("!!!not base64", ctx).signed, false);
  assert.equal(signer.signedCount, 0);
  assert.equal(signer.refusedCount, Object.keys(attacks).length + 1);
  assert.equal(verifyAudit(audit.lines()).ok, true);
});

test("(b2) REVIEW verdict is not signed (fail-closed on anything other than ALLOW)", () => {
  const keyPair = generateKeyPairSync("ed25519");
  const der = keyPair.publicKey.export({ type: "spki", format: "der" });
  const me = b58encode(new Uint8Array(der.subarray(der.length - 32)));
  const signer = new IsolatedSigner({ keyPair, policy: { agent_wallet: me, max_per_tx_lamports: "50000000", daily_budget_lamports: "100000000", min_reserve_lamports: "10000000", allowed_destinations: [vendor], allowed_programs: [PROGRAMS.SYSTEM] } });
  // no balance supplied -> BALANCE_UNKNOWN (medium) -> REVIEW
  const r = signer.signTransaction(mk(me, [ix.systemTransfer(me, vendor, 1000000n)]), { now: NOW });
  assert.equal(r.decision.verdict, "REVIEW");
  assert.equal(r.signed, false);
  assert.equal(r.signature, null);
});

test("(c) post-check swap / digest mismatch is rejected fail-closed, even when the swapped tx is itself allowed", () => {
  const { signer, agent, me } = setup();
  const checked = mk(me, [ix.systemTransfer(me, vendor, 1000000n)]);
  const checkedDigest = sha(decodeTransaction(checked).messageBytes);
  // agent swaps to a different, policy-allowed payment (bigger amount, other allowlisted recipient)
  const swapped = mk(me, [ix.systemTransfer(me, payroll, 40000000n)]);
  const r = agent.signTransaction(swapped, { ...ctx, expectedDigestSha256: checkedDigest, label: "swap" });
  assert.equal(r.signed, false);
  assert.equal(r.reasons[0].code, "DIGEST_MISMATCH");
  assert.equal(signer.signedCount, 0);
  // same bytes with the matching digest are signed
  const ok = agent.signTransaction(checked, { ...ctx, expectedDigestSha256: checkedDigest });
  assert.equal(ok.signed, true);
  // swapping the recipient inside the already signed tx is detected by verifySigned
  const swappedSigned = mk(me, [ix.systemTransfer(me, payroll, 40000000n)]);
  swappedSigned.set(ok.signatureBytes, 1);
  const v = agent.verifySigned(swappedSigned, ok.txDigestSha256);
  assert.equal(v.ok, false);
  assert.equal(v.code, "DIGEST_MISMATCH");
});

test("(c2) mutating the caller's buffer after the call starts cannot change what is inspected or signed", () => {
  const { agent, me } = setup();
  const raw = mk(me, [ix.systemTransfer(me, vendor, 1000000n)]);
  const original = new Uint8Array(raw);
  const p = agent.signTransaction(raw, ctx);
  raw.fill(0xff); // caller scribbles over its buffer
  assert.equal(p.signed, true);
  assert.deepEqual(decodeTransaction(p.signedTransaction).messageBytes, decodeTransaction(original).messageBytes);
  assert.equal(agent.verifySigned(p.signedTransaction, p.txDigestSha256).ok, true);
});

test("(c3) tampering any message byte of a signed transaction fails verification", () => {
  const { agent, me } = setup();
  const r = agent.signTransaction(mk(me, [ix.systemTransfer(me, vendor, 1000000n)]), ctx);
  const msgStart = r.signedTransaction.length - decodeTransaction(r.signedTransaction).messageBytes.length;
  for (let i = msgStart; i < r.signedTransaction.length; i += 7) {
    const t = new Uint8Array(r.signedTransaction);
    t[i] ^= 0x01;
    assert.equal(agent.verifySigned(t, r.txDigestSha256).ok, false, "byte " + i);
  }
  const stripped = new Uint8Array(r.signedTransaction);
  stripped.fill(0, 1, 65);
  assert.equal(agent.verifySigned(stripped, r.txDigestSha256).code, "SIGNATURE_MISSING");
  assert.equal(agent.verifySigned(r.signedTransaction, "00".repeat(32)).code, "DIGEST_MISMATCH");
});

test("the agent handle and signer expose no private key material; policy must match signer key", () => {
  const { signer, agent, policy, keyPair } = setup();
  const pem = keyPair.privateKey.export({ type: "pkcs8", format: "pem" });
  const seedHex = keyPair.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("hex");
  for (const obj of [signer, agent]) {
    const dump = JSON.stringify(obj) + String(obj) + Object.getOwnPropertyNames(obj).join(",");
    assert.ok(!dump.includes(seedHex));
    assert.ok(!/PRIVATE KEY/.test(dump));
    assert.ok(!Object.getOwnPropertyNames(obj).some((k) => /private|secret|seed/i.test(k)));
  }
  void pem;
  assert.deepEqual(Object.keys(agent).sort(), ["publicKey", "signTransaction", "verifySigned"]);
  assert.throws(() => new IsolatedSigner({ keyPair, policy: { ...policy, agent_wallet: vendor } }), /does not match/);
  assert.equal(b58decode(signer.publicKey).length, 32);
  void createPublicKey;
});

test("spend ledger is committed only for signed transactions", () => {
  const { signer, me } = setup();
  signer.signTransaction(mk(me, [ix.systemTransfer(me, attacker, 1000000n)]), ctx); // denied
  assert.equal(signer.guard.ledger.txCount, 0);
  signer.signTransaction(mk(me, [ix.systemTransfer(me, vendor, 1000000n)]), ctx);
  assert.equal(signer.guard.ledger.txCount, 1);
  assert.equal(signer.guard.ledger.spentLamports, 1000000n);
});
