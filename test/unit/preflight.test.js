import { test } from "node:test";
import assert from "node:assert/strict";
import { parseTokenAccount, diffSnapshots, displayVerdict, combineVerdict } from "../../src/preflight.js";
import { PROGRAMS } from "../../src/programs.js";
import { b58decode, b58encode } from "../../src/base58.js";
import { demoKey } from "../../src/ix.js";

const agent = demoKey("agent-wallet");
const attacker = demoKey("attacker");
const mint = demoKey("mint");
const tokenAcct = demoKey("agent-usdc-ata");

function tokenData({ owner, amount, delegate = null, delegatedAmount = 0n, closeAuthority = null }) {
  const data = new Uint8Array(165);
  data.set(b58decode(mint), 0);
  data.set(b58decode(owner), 32);
  let n = BigInt(amount);
  for (let i = 0; i < 8; i++) { data[64 + i] = Number(n & 0xffn); n >>= 8n; }
  if (delegate) {
    data[72] = 1;
    data.set(b58decode(delegate), 76);
  }
  data[108] = 1;
  let d = BigInt(delegatedAmount);
  for (let i = 0; i < 8; i++) { data[121 + i] = Number(d & 0xffn); d >>= 8n; }
  if (closeAuthority) {
    data[129] = 1;
    data.set(b58decode(closeAuthority), 133);
  }
  return data;
}

function acct(ownerProgram, lamports, data) {
  return { lamports: BigInt(lamports), owner: ownerProgram, data, executable: false };
}

test("parseTokenAccount reads owner, amount, delegate and close authority", () => {
  const data = tokenData({ owner: agent, amount: 42n, delegate: attacker, delegatedAmount: (1n << 64n) - 1n, closeAuthority: attacker });
  const parsed = parseTokenAccount(data, PROGRAMS.TOKEN);
  assert.equal(parsed.owner, agent);
  assert.equal(parsed.amount, 42n);
  assert.equal(parsed.delegate, attacker);
  assert.equal(parsed.delegatedAmount, (1n << 64n) - 1n);
  assert.equal(parsed.closeAuthority, attacker);
  assert.equal(parseTokenAccount(data, PROGRAMS.SYSTEM), null);
});

test("diff blocks an unlimited delegate that leaves SOL balance almost unchanged", () => {
  const beforeTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: agent, amount: 1000n }));
  const afterTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: agent, amount: 1000n, delegate: attacker, delegatedAmount: (1n << 64n) - 1n }));
  const walletBefore = acct(PROGRAMS.SYSTEM, 1_000_000_000, new Uint8Array());
  const walletAfter = acct(PROGRAMS.SYSTEM, 999_995_000, new Uint8Array());
  const diff = diffSnapshots([agent, tokenAcct], [walletBefore, beforeTok], [walletAfter, afterTok], agent);
  assert.ok(diff.findings.some((f) => f.code === "TOKEN_DELEGATE_CHANGED"));
  const row = diff.rows.find((r) => r.account === tokenAcct && r.field === "delegate");
  assert.equal(row.before, "none");
  assert.equal(row.after, attacker);
  assert.equal(row.changed, true);
  assert.equal(combineVerdict("ALLOW", diff.findings, null), "DENY");
  assert.equal(displayVerdict("DENY"), "BLOCK");
});

test("diff blocks SetAuthority when the simulated token owner changes", () => {
  const beforeTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: agent, amount: 1000n }));
  const afterTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: attacker, amount: 1000n }));
  const diff = diffSnapshots([tokenAcct], [beforeTok], [afterTok], agent);
  assert.ok(diff.findings.some((f) => f.code === "TOKEN_OWNER_CHANGED"));
});

test("diff does not treat a counterparty token account as the agent's", () => {
  const other = demoKey("vendor");
  const beforeTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: other, amount: 5n }));
  const afterTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: attacker, amount: 5n, delegate: attacker, delegatedAmount: 5n }));
  const diff = diffSnapshots([tokenAcct], [beforeTok], [afterTok], agent);
  assert.equal(diff.findings.length, 0);
});

test("failed simulation leaves the after-state unavailable instead of reporting a close", () => {
  const beforeTok = acct(PROGRAMS.TOKEN, 2039280, tokenData({ owner: agent, amount: 1000n }));
  const diff = diffSnapshots([tokenAcct], [beforeTok], null, agent);
  assert.equal(diff.findings.length, 0);
  assert.ok(diff.rows.every((r) => r.after === "unavailable"));
});

test("display verdict keeps REVIEW and maps DENY to BLOCK", () => {
  assert.equal(displayVerdict("ALLOW"), "ALLOW");
  assert.equal(displayVerdict("REVIEW"), "REVIEW");
  assert.equal(displayVerdict("DENY"), "BLOCK");
  assert.equal(b58encode(b58decode(agent)), agent);
});
