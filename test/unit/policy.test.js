import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizePolicy, PolicyError, toU64 } from "../../src/policy.js";
import { DEMO_POLICY, K } from "../../src/scenarios.js";
import { U64_MAX } from "../../src/bytes.js";

test("demo policy normalizes to frozen BigInt policy", () => {
  const p = normalizePolicy(DEMO_POLICY);
  assert.equal(p.max_per_tx_lamports, 50000000n);
  assert.ok(Object.isFrozen(p) && Object.isFrozen(p.allowed_destinations) && Object.isFrozen(p.token_limits));
  assert.throws(() => { p.max_per_tx_lamports = 1n; });
});

test("toU64 rejects negative, NaN, Infinity, floats, overflow, junk", () => {
  for (const bad of [-1, -0.5, NaN, Infinity, -Infinity, 1.5, 2 ** 60, "-1", "1e9", "0x10", "", " ", "18446744073709551616", null, undefined, {}, [], true]) assert.throws(() => toU64(bad, "f"), PolicyError, String(bad));
  assert.equal(toU64("18446744073709551615", "f"), U64_MAX);
  assert.equal(toU64(0, "f"), 0n);
  assert.equal(toU64(" 42 ", "f"), 42n);
});

test("policy validation is fail-closed", () => {
  const base = { ...DEMO_POLICY };
  const bad = [
    null, [], "x",
    { ...base, agent_wallet: "nope" },
    { ...base, max_per_tx_lamports: -5 },
    { ...base, daily_budget_lamports: NaN },
    { ...base, max_per_tx_lamports: "200000000", daily_budget_lamports: "100000000" },
    { ...base, allowed_destinations: ["bad"] },
    { ...base, allowed_destinations: "notarray" },
    { ...base, unknown_field_typo: 1 },
    { ...base, max_slippage_bps: 10001 },
    { ...base, kill_switch: "yes" === "yes" ? undefined : 1, strict: "true" },
    { ...base, denied_programs: [base.allowed_programs[0]] },
    { ...base, token_limits: { bad: { max_per_tx: 1, daily_budget: 1 } } },
    { ...base, token_limits: { [K.vendor]: { max_per_tx: 10, daily_budget: 5 } } },
    { ...base, token_limits: [] },
  ];
  for (const b of bad) assert.throws(() => normalizePolicy(b), PolicyError, JSON.stringify(b)?.slice(0, 80));
});
