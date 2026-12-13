#!/usr/bin/env node
// Micro-benchmark: decision latency of the guardrail on this machine (no network).
import { Guardrail, SCENARIOS, DEMO_POLICY } from "../src/index.js";

const N = Number(process.argv[2] || 5000);
const pick = (id) => SCENARIOS.find((s) => s.id === id).payload();
const cases = { legit_payment: pick("legit_payment"), unlimited_approve: pick("unlimited_approve"), hidden_instruction: pick("hidden_instruction") };
const out = { node: process.version, iterations: N, results: {} };
for (const [name, tx] of Object.entries(cases)) {
  const g = new Guardrail(DEMO_POLICY, { now: () => 0 });
  for (let i = 0; i < 200; i++) g.evaluateTransaction(tx, { balanceLamports: 1000000000n, commit: false });
  const t = [];
  for (let i = 0; i < N; i++) {
    const s = performance.now();
    g.evaluateTransaction(tx, { balanceLamports: 1000000000n, commit: false });
    t.push(performance.now() - s);
  }
  t.sort((a, b) => a - b);
  const q = (p) => Number((t[Math.min(t.length - 1, Math.floor(p * t.length))] * 1000).toFixed(1));
  out.results[name] = { p50_us: q(0.5), p99_us: q(0.99), decisions_per_sec: Math.round(N / (t.reduce((a, b) => a + b, 0) / 1000)) };
}
console.log(JSON.stringify(out, null, 2));
