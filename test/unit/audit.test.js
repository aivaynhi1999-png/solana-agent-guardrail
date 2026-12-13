import { test } from "node:test";
import assert from "node:assert/strict";
import { AuditLog, verifyAudit, GENESIS } from "../../src/audit.js";
import { SCENARIOS, runScenario, DEMO_POLICY } from "../../src/scenarios.js";
import { Guardrail } from "../../src/engine.js";

function chain() {
  const audit = new AuditLog();
  for (const s of SCENARIOS) runScenario(s, { guardrail: new Guardrail(DEMO_POLICY, { audit }) });
  return audit.lines();
}

test("full demo produces a verifiable chain; empty chain is valid", () => {
  const lines = chain();
  assert.ok(lines.length >= SCENARIOS.length);
  const v = verifyAudit(lines);
  assert.equal(v.ok, true);
  assert.equal(verifyAudit("").ok, true);
  assert.equal(JSON.parse(lines[0]).prev, GENESIS);
});

test("any edit, deletion, reorder, insertion or garbage is detected", () => {
  const lines = chain();
  for (const field of ["verdict", "codes", "ts", "input_sha256", "kind", "policy"]) {
    const l = [...lines];
    const r = JSON.parse(l[2]);
    r[field] = field === "codes" ? ["NONE"] : "tampered";
    l[2] = JSON.stringify(r);
    const v = verifyAudit(l);
    assert.equal(v.ok, false, field);
    assert.equal(v.firstBadLine, 3);
  }
  assert.equal(verifyAudit(lines.filter((_, i) => i !== 1)).ok, false, "deletion");
  const sw = [...lines]; [sw[1], sw[2]] = [sw[2], sw[1]];
  assert.equal(verifyAudit(sw).ok, false, "reorder");
  assert.equal(verifyAudit([lines[0], lines[0], ...lines.slice(1)]).ok, false, "insertion");
  assert.equal(verifyAudit([...lines.slice(0, 3), "{not json"]).ok, false, "garbage");
});

test("deterministic: two identical runs give identical head hashes", () => {
  assert.equal(verifyAudit(chain()).head, verifyAudit(chain()).head);
});

test("sink receives every line", () => {
  const got = [];
  const a = new AuditLog({ sink: (l) => got.push(l) });
  a.append({ kind: "x" }); a.append({ kind: "y" });
  assert.equal(got.length, 2);
  assert.ok(verifyAudit(got).ok);
});
