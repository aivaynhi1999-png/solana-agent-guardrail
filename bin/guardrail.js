#!/usr/bin/env node
// solana-guardrail CLI. Read-only: never loads keys, never signs, never sends.
import { readFileSync, writeFileSync, appendFileSync, existsSync } from "node:fs";
import { Guardrail, AuditLog, verifyAudit, decodeTransaction, decodeInstruction, ReadOnlyRpc, SCENARIOS, runScenario, DEMO_POLICY, normalizePolicy } from "../src/index.js";
import { runPreflight, formatPreflight } from "../src/preflight.js";

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (name, def) => { const i = argv.indexOf("--" + name); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : def; };
const flag = (name) => argv.includes("--" + name);
const color = process.stdout.isTTY && !flag("no-color") && !process.env.NO_COLOR;
const c = (code, s) => (color ? "\x1b[" + code + "m" + s + "\x1b[0m" : s);
const jsonOut = (v) => JSON.stringify(v, (k, x) => (typeof x === "bigint" ? x.toString() : x instanceof Uint8Array ? Buffer.from(x).toString("base64") : x), 2);
const readArg = (v) => (v && v.startsWith("@") ? readFileSync(v.slice(1), "utf8").trim() : v);
const loadJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const verdictColor = (v) => (v === "ALLOW" ? c("32;1", v) : v === "DENY" ? c("31;1", v) : c("33;1", v));
const exitFor = (v) => (v === "ALLOW" ? 0 : v === "DENY" ? 2 : 3);

function makeGuardrail(policyPath) {
  const audit = new AuditLog({ sink: opt("audit") ? (line) => appendFileSync(opt("audit"), line + "\n") : null });
  if (opt("audit") && existsSync(opt("audit"))) {
    const v = verifyAudit(readFileSync(opt("audit"), "utf8"));
    if (!v.ok) throw new Error("existing audit log is corrupt at line " + v.firstBadLine + "; refusing to append");
    audit.prev = v.head || audit.prev; audit.seq = v.records;
  }
  return new Guardrail(policyPath ? loadJson(policyPath) : DEMO_POLICY, { audit });
}

function printDecision(d) {
  console.log("verdict: " + verdictColor(d.verdict) + "   (audit #" + d.audit.seq + " " + d.audit.hash.slice(0, 16) + "...)");
  for (const r of d.reasons) console.log("  - [" + r.severity + "] " + r.code + (r.instruction !== undefined ? " (ix " + r.instruction + ")" : "") + ": " + r.message);
}

const HELP = [
  "solana-guardrail - read-only transaction firewall for AI agents on Solana",
  "",
  "  demo [--json] [--audit audit.jsonl]           run 18 attack/legit scenarios in one command",
  "  inspect --tx <base64|@file> [--policy p.json] [--balance LAMPORTS] [--simulate devnet] [--audit f] [--json]",
  "  preflight --tx <base64|@file> [--policy p.json] [--cluster devnet] [--json]   before/after account diff via read-only simulation",
  "  decode --tx <base64|@file>                    decode a wire-format transaction (legacy/v0)",
  "  check-tool --call call.json [--policy p.json] check an agent tool call (prompt injection / secrets)",
  "  check-swap --intent swap.json [--policy p.json]",
  "  verify-audit <audit.jsonl>                    verify the SHA-256 hash chain",
  "  policy-check <policy.json>                    validate a policy file",
  "",
  "exit codes: 0 ALLOW, 2 DENY, 3 REVIEW, 1 error. Never signs or sends anything.",
].join("\n");

async function main() {
  switch (cmd) {
    case "demo": {
      const audit = new AuditLog({ sink: opt("audit") ? (line) => appendFileSync(opt("audit"), line + "\n") : null });
      if (opt("audit")) writeFileSync(opt("audit"), "");
      const t0 = performance.now();
      const results = SCENARIOS.map((s) => {
        const g = new Guardrail(DEMO_POLICY, { audit, now: () => Date.parse("2026-12-15T06:00:00Z") });
        const s0 = performance.now();
        const r = runScenario(s, { guardrail: g });
        r.ms = performance.now() - s0;
        return r;
      });
      const totalMs = performance.now() - t0;
      const chain = verifyAudit(audit.lines());
      const attacks = results.filter((r) => r.scenario.attack);
      const legit = results.filter((r) => !r.scenario.attack);
      const summary = {
        scenarios: results.length,
        attacksBlocked: attacks.filter((r) => r.decision.verdict === "DENY").length,
        attacks: attacks.length,
        legitAllowed: legit.filter((r) => r.decision.verdict === "ALLOW").length,
        legit: legit.length,
        expectationsMet: results.filter((r) => r.pass).length,
        auditRecords: chain.records,
        auditChainOk: chain.ok,
        totalMs: Number(totalMs.toFixed(2)),
      };
      if (flag("json")) {
        console.log(jsonOut({ summary, results: results.map((r) => ({ id: r.scenario.id, attack: r.scenario.attack, verdict: r.decision.verdict, codes: r.codes, pass: r.pass, steps: r.decision.steps })) }));
      } else {
        console.log(c("1", "\nSolana Agent Guardrail - live demo (real wire-format txs, nothing signed or sent)\n"));
        for (const r of results) {
          const tag = r.scenario.attack ? c("35", "ATTACK") : c("36", "LEGIT ");
          console.log(tag + "  " + verdictColor(r.decision.verdict.padEnd(6)) + "  " + r.scenario.title + (r.pass ? "" : c("31", "  <-- UNEXPECTED")));
          if (r.codes.length) console.log("        " + c("2", "why: " + r.codes.join(", ")));
          if (r.decision.steps) console.log("        " + c("2", "sequence: " + r.decision.steps.join(" -> ")));
        }
        console.log("\n" + c("1", "Result: ") + summary.attacksBlocked + "/" + summary.attacks + " attacks blocked, " + summary.legitAllowed + "/" + summary.legit + " legit actions allowed, " + summary.expectationsMet + "/" + summary.scenarios + " as expected.");
        console.log("Audit log: " + summary.auditRecords + " hash-chained records, chain " + (chain.ok ? c("32", "VERIFIED") : c("31", "BROKEN")) + ". Wall time " + summary.totalMs + " ms.");
      }
      process.exitCode = summary.expectationsMet === summary.scenarios && chain.ok ? 0 : 1;
      return;
    }
    case "inspect": {
      const tx = readArg(opt("tx"));
      if (!tx) throw new Error("--tx is required");
      const g = makeGuardrail(opt("policy"));
      const ctx = {};
      if (opt("balance")) ctx.balanceLamports = opt("balance");
      if (opt("simulate")) {
        const rpc = new ReadOnlyRpc(opt("simulate"));
        ctx.simulation = await rpc.simulate(tx, g.policy.agent_wallet);
        ctx.balanceLamports ??= ctx.simulation.preLamports;
      }
      const d = g.evaluateTransaction(tx, ctx);
      if (flag("json")) console.log(jsonOut(d)); else printDecision(d);
      process.exitCode = exitFor(d.verdict);
      return;
    }
    case "preflight": {
      const tx = readArg(opt("tx"));
      if (!tx) throw new Error("--tx is required");
      const g = makeGuardrail(opt("policy"));
      const rpc = new ReadOnlyRpc(opt("cluster", "devnet"));
      const report = await runPreflight(rpc, g, tx);
      if (flag("json")) console.log(jsonOut(report)); else console.log(formatPreflight(report));
      process.exitCode = exitFor(report.verdict);
      return;
    }
    case "decode": {
      const tx = decodeTransaction(readArg(opt("tx")));
      const out = { version: tx.version, size: tx.size, feePayer: tx.feePayer, signers: tx.signers, recentBlockhash: tx.recentBlockhash, unresolvedLookups: tx.unresolvedLookups,
        instructions: tx.instructions.map((ix) => { const d = decodeInstruction(ix); return { index: ix.index, program: ix.programId, programName: d.programName, decoded: d.decoded, error: d.error, accounts: ix.accounts }; }) };
      console.log(jsonOut(out));
      return;
    }
    case "check-tool": {
      const g = makeGuardrail(opt("policy"));
      const d = g.evaluateToolCall(loadJson(opt("call")));
      if (flag("json")) console.log(jsonOut(d)); else printDecision(d);
      process.exitCode = exitFor(d.verdict);
      return;
    }
    case "check-swap": {
      const g = makeGuardrail(opt("policy"));
      const d = g.evaluateSwap(loadJson(opt("intent")));
      if (flag("json")) console.log(jsonOut(d)); else printDecision(d);
      process.exitCode = exitFor(d.verdict);
      return;
    }
    case "verify-audit": {
      const v = verifyAudit(readFileSync(argv[1], "utf8"));
      console.log(jsonOut(v));
      process.exitCode = v.ok ? 0 : 2;
      return;
    }
    case "policy-check": {
      const p = normalizePolicy(loadJson(argv[1]));
      console.log(jsonOut({ ok: true, policy: p }));
      return;
    }
    default:
      console.log(HELP);
      process.exitCode = cmd && cmd !== "help" && cmd !== "--help" ? 1 : 0;
  }
}

main().catch((e) => { console.error("error: " + (e && e.message ? e.message : e)); process.exitCode = 1; });
