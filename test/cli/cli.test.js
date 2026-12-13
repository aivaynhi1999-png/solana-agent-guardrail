import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const run = (...args) => spawnSync(process.execPath, [join(root, "bin/guardrail.js"), ...args], { cwd: root, encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });
const tmp = mkdtempSync(join(tmpdir(), "sag-cli-"));

test("demo --json: every scenario as expected, audit chain ok, exit 0", () => {
  const r = run("demo", "--json");
  assert.equal(r.status, 0, r.stderr);
  const { summary } = JSON.parse(r.stdout);
  assert.equal(summary.expectationsMet, summary.scenarios);
  assert.equal(summary.attacksBlocked, summary.attacks);
  assert.equal(summary.legitAllowed, summary.legit);
  assert.equal(summary.auditChainOk, true);
});

test("demo (human output) + persisted audit verifies; tampered audit fails with exit 2", () => {
  const audit = join(tmp, "audit.jsonl");
  const r = run("demo", "--audit", audit);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /attacks blocked/);
  assert.equal(run("verify-audit", audit).status, 0);
  const lines = readFileSync(audit, "utf8").trim().split("\n");
  const rec = JSON.parse(lines[0]); rec.verdict = rec.verdict === "ALLOW" ? "DENY" : "ALLOW"; lines[0] = JSON.stringify(rec);
  writeFileSync(audit, lines.join("\n") + "\n");
  const v = run("verify-audit", audit);
  assert.equal(v.status, 2);
  assert.equal(JSON.parse(v.stdout).firstBadLine, 1);
  // refuses to append to a corrupt log
  const app = run("inspect", "--tx", "@examples/tx-legit-payment.b64", "--policy", "examples/policy.json", "--balance", "1000000000", "--audit", audit);
  assert.equal(app.status, 1);
  assert.match(app.stderr, /corrupt/);
});

test("inspect: exit codes 0 ALLOW / 2 DENY / 3 REVIEW; JSON output", () => {
  assert.equal(run("inspect", "--tx", "@examples/tx-legit-payment.b64", "--policy", "examples/policy.json", "--balance", "1000000000").status, 0);
  for (const f of ["tx-drain.b64", "tx-unlimited-approve.b64", "tx-set-authority.b64", "tx-hidden-instruction.b64", "tx-durable-nonce.b64"]) assert.equal(run("inspect", "--tx", "@examples/" + f, "--policy", "examples/policy.json", "--balance", "1000000000").status, 2, f);
  const rv = run("inspect", "--tx", "@examples/tx-legit-payment.b64", "--policy", "examples/policy.json");
  assert.equal(rv.status, 3, "no balance -> REVIEW");
  const j = JSON.parse(run("inspect", "--tx", "@examples/tx-drain.b64", "--policy", "examples/policy.json", "--balance", "1000000000", "--json").stdout);
  assert.equal(j.verdict, "DENY");
  assert.equal(j.mode, "READ_ONLY_NO_SIGNATURE");
  assert.equal(run("inspect", "--tx", "garbage!!", "--balance", "1").status, 2);
});

test("decode, check-tool, check-swap, policy-check, help", () => {
  const d = JSON.parse(run("decode", "--tx", "@examples/tx-unlimited-approve.b64").stdout);
  assert.equal(d.instructions[0].decoded.type, "approve");
  assert.equal(d.instructions[0].decoded.amount, "18446744073709551615");
  assert.equal(run("check-tool", "--call", "examples/toolcall-injection.json", "--policy", "examples/policy.json").status, 2);
  assert.equal(run("check-swap", "--intent", "examples/swap-legit.json", "--policy", "examples/policy.json").status, 0);
  assert.equal(run("check-swap", "--intent", "examples/swap-slippage-bomb.json", "--policy", "examples/policy.json").status, 2);
  assert.equal(run("policy-check", "examples/policy.json").status, 0);
  const badPolicy = join(tmp, "bad.json"); writeFileSync(badPolicy, JSON.stringify({ agent_wallet: "x" }));
  assert.equal(run("policy-check", badPolicy).status, 1);
  assert.equal(run("help").status, 0);
  assert.equal(run("bogus").status, 1);
});

test("examples/agent-integration.js: signer called only for the allowed tx", () => {
  const r = spawnSync(process.execPath, [join(root, "examples/agent-integration.js")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /legit_payment: signed/);
  assert.match(r.stdout, /drain_wallet: blocked/);
  assert.match(r.stdout, /signer was called 1 time\(s\)/);
});

test("examples are reproducible from the scenario library", () => {
  const before = readFileSync(join(root, "examples/tx-drain.b64"), "utf8");
  const g = spawnSync(process.execPath, [join(root, "scripts/gen-examples.js")], { encoding: "utf8" });
  assert.equal(g.status, 0);
  assert.equal(readFileSync(join(root, "examples/tx-drain.b64"), "utf8"), before);
});
