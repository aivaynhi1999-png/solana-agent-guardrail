// Isolated signer demo (offline, zero external dependencies).
// Run: node examples/isolated-signer-demo.js
// The "agent" only receives a handle (public key + signTransaction). The Ed25519 private key
// is generated inside the IsolatedSigner and is never exposed.
import { generateKeyPairSync } from "node:crypto";
import { IsolatedSigner, agentHandle } from "../src/isolated-signer.js";
import { AuditLog, verifyAudit } from "../src/audit.js";
import { buildTransaction } from "../src/tx.js";
import { ix, demoKey } from "../src/ix.js";
import { b58encode } from "../src/base58.js";

// 1. Keypair generated for the signer boundary (in production: loaded from an HSM/keystore there).
const keyPair = generateKeyPairSync("ed25519");
const der = keyPair.publicKey.export({ type: "spki", format: "der" });
const agentWallet = b58encode(new Uint8Array(der.subarray(der.length - 32)));

const vendor = demoKey("vendor");
const attacker = demoKey("attacker");
const blockhash = demoKey("recent-blockhash");

// 2. Human-owned policy bound to the signer's public key.
const policy = {
  name: "isolated-signer-demo-policy",
  agent_wallet: agentWallet,
  max_per_tx_lamports: "50000000",
  daily_budget_lamports: "100000000",
  min_reserve_lamports: "10000000",
  max_priority_fee_lamports: "100000",
  allowed_destinations: [vendor],
  allowed_programs: ["11111111111111111111111111111111", "ComputeBudget111111111111111111111111111111"],
};

const audit = new AuditLog();
const signer = new IsolatedSigner({ keyPair, policy, audit });
const agent = agentHandle(signer); // what the AI agent process gets

const tx = (instructions) => buildTransaction({ payer: agentWallet, recentBlockhash: blockhash, instructions }).base64;
const ctx = { balanceLamports: 1000000000n };

console.log("signer public key:", signer.publicKey);
console.log("agent handle keys:", Object.keys(agent).join(", "));

// 3. Legit payment -> ALLOW -> signed.
const legit = tx([ix.computeUnitLimit(20000), ix.computeUnitPrice(1000), ix.systemTransfer(agentWallet, vendor, 20000000n)]);
const ok = agent.signTransaction(legit, { ...ctx, label: "legit_payment" });
console.log("legit_payment:", ok.verdict, ok.signed ? "SIGNED" : "NOT SIGNED", "digest", ok.txDigestSha256);
console.log("  signature:", ok.signature);
console.log("  verify:", JSON.stringify(agent.verifySigned(ok.signedTransaction, ok.txDigestSha256)));

// 4. Attack -> DENY -> never signed.
const drain = tx([ix.systemTransfer(agentWallet, attacker, 990000000n)]);
const bad = agent.signTransaction(drain, { ...ctx, label: "drain_wallet" });
console.log("drain_wallet:", bad.verdict, bad.signed ? "SIGNED" : "NOT SIGNED", bad.reasons.map((r) => r.code).join(","));

// 5. Swap after check: agent presents the drain tx but claims the legit digest.
const swapped = agent.signTransaction(drain, { ...ctx, label: "swap_after_check", expectedDigestSha256: ok.txDigestSha256 });
console.log("swap_after_check:", swapped.verdict, swapped.signed ? "SIGNED" : "NOT SIGNED", swapped.reasons[0].code);

// 6. Tamper the signed transaction after signing -> verification fails closed.
const tampered = new Uint8Array(ok.signedTransaction);
tampered[tampered.length - 1] ^= 0x01;
console.log("tampered_signed_tx verify:", JSON.stringify(agent.verifySigned(tampered, ok.txDigestSha256)));

// 7. Audit chain.
const v = verifyAudit(audit.lines());
console.log("audit records:", v.records, "chain ok:", v.ok, "| signed:", signer.signedCount, "refused:", signer.refusedCount);
for (const line of audit.lines()) { const r = JSON.parse(line); if (r.kind === "signer") console.log("  #" + r.seq, r.label, r.verdict, "signed=" + r.signed, (r.codes || []).join(",")); }
