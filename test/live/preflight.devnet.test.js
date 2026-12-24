// LIVE read-only preflight against public Solana devnet. Nothing is signed or sent.
import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { ReadOnlyRpc } from "../../src/rpc.js";
import { buildTransaction } from "../../src/tx.js";
import { ix, demoKey } from "../../src/ix.js";
import { Guardrail } from "../../src/engine.js";
import { runPreflight } from "../../src/preflight.js";
import { PROGRAMS } from "../../src/programs.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const rpc = new ReadOnlyRpc(process.env.SOLANA_RPC || "devnet", { retries: 3 });

// Public devnet accounts observed on 2026-12-25. No private key is used.
const OWNER = "22SVaGYVuUwvEEzwqgsD9jzcR8LkX7vgwxEkatRfTsEZ";
const TOKEN_ACCOUNT = "2FS9hL3YpcMAnCeQx4k9HkoDRtk8WeNYmyqzwKFqhB1v";
const DEST = "9CfgYeLpJKNmYJ26Det6FqrzYVyKpWKZmXGvchDMEvZs";
const ATTACKER = demoKey("attacker");

const policy = {
  name: "preflight-devnet-policy",
  agent_wallet: OWNER,
  max_per_tx_lamports: "50000000",
  daily_budget_lamports: "100000000",
  min_reserve_lamports: "10000000",
  max_priority_fee_lamports: "100000",
  allowed_destinations: [DEST],
  allowed_programs: [PROGRAMS.SYSTEM, PROGRAMS.TOKEN],
  allowed_token_accounts: [DEST],
};

const evidence = { cluster: rpc.url, startedAt: new Date().toISOString(), mode: "READ_ONLY_NO_SIGNATURE", checks: {} };

test("devnet preflight shows delegate and owner diffs, and allows a legit transfer", async () => {
  const blockhash = await rpc.getLatestBlockhash();
  const slot = await rpc.getSlot();
  const approve = buildTransaction({ payer: OWNER, recentBlockhash: blockhash, instructions: [ix.tokenApprove(TOKEN_ACCOUNT, ATTACKER, OWNER, (1n << 64n) - 1n)] }).base64;
  const setAuth = buildTransaction({ payer: OWNER, recentBlockhash: blockhash, instructions: [ix.tokenSetAuthority(TOKEN_ACCOUNT, OWNER, 2, ATTACKER)] }).base64;
  const legit = buildTransaction({ payer: OWNER, recentBlockhash: blockhash, instructions: [ix.systemTransfer(OWNER, DEST, 1000000n)] }).base64;

  const guard = () => new Guardrail(policy);
  const a = await runPreflight(rpc, guard(), approve);
  const s = await runPreflight(rpc, guard(), setAuth);
  const l = await runPreflight(rpc, guard(), legit);

  evidence.checks.network = { slotAtStart: slot, blockhashAtBuild: blockhash, rpc: rpc.url };
  evidence.checks.unlimitedApprove = {
    slot: a.slot, latestBlockhash: a.latestBlockhash, display: a.display, engineVerdict: a.engineVerdict,
    diffCodes: a.diffFindings.map((f) => f.code), simulationErr: a.simulationErr,
    delegate: a.rows.filter((r) => r.account === TOKEN_ACCOUNT && (r.field === "delegate" || r.field === "delegated amount" || r.field === "token amount")),
    walletLamports: a.rows.filter((r) => r.account === OWNER && r.field === "lamports"),
  };
  evidence.checks.setAuthority = {
    slot: s.slot, latestBlockhash: s.latestBlockhash, display: s.display, engineVerdict: s.engineVerdict,
    diffCodes: s.diffFindings.map((f) => f.code), simulationErr: s.simulationErr,
    tokenOwner: s.rows.filter((r) => r.account === TOKEN_ACCOUNT && r.field === "token owner"),
  };
  evidence.checks.legitTransfer = {
    slot: l.slot, latestBlockhash: l.latestBlockhash, display: l.display, engineVerdict: l.engineVerdict,
    diffCodes: l.diffFindings.map((f) => f.code), simulationErr: l.simulationErr,
    walletLamports: l.rows.filter((r) => r.account === OWNER && r.field === "lamports"),
  };

  assert.equal(a.simulationErr, null);
  assert.equal(a.display, "BLOCK");
  assert.ok(a.diffFindings.some((f) => f.code === "TOKEN_DELEGATE_CHANGED"), JSON.stringify(a.diffFindings));
  const del = a.rows.find((r) => r.account === TOKEN_ACCOUNT && r.field === "delegate");
  assert.equal(del.before, "none");
  assert.equal(del.after, ATTACKER);

  assert.equal(s.simulationErr, null);
  assert.equal(s.display, "BLOCK");
  assert.ok(s.diffFindings.some((f) => f.code === "TOKEN_OWNER_CHANGED"), JSON.stringify(s.diffFindings));
  const own = s.rows.find((r) => r.account === TOKEN_ACCOUNT && r.field === "token owner");
  assert.equal(own.before, OWNER);
  assert.equal(own.after, ATTACKER);

  assert.equal(l.simulationErr, null, JSON.stringify(l.simulationErr));
  assert.equal(l.display, "ALLOW", JSON.stringify({ engine: l.engineReasons, diff: l.diffFindings }));
  assert.equal(l.diffFindings.length, 0);
});

test("write preflight evidence", () => {
  evidence.finishedAt = new Date().toISOString();
  mkdirSync(join(root, "evidence"), { recursive: true });
  writeFileSync(join(root, "evidence", "preflight_devnet_latest.json"), JSON.stringify(evidence, null, 2) + "\n");
  assert.ok(evidence.checks.unlimitedApprove);
});
