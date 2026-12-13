// Real headless Chrome, real clicks via the DevTools protocol, on the single-file offline demo.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { launch } from "./_cdp.js";
import { SCENARIOS } from "../../src/scenarios.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const url = "file://" + join(root, "docs/index.html");
let b;
const requests = [];

before(async () => {
  assert.ok(existsSync(join(root, "docs/index.html")), "run npm run build:demo first");
  b = await launch();
  await b.send("Network.enable");
  await b.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await b.goto(url);
});
after(async () => { if (b) await b.close(); });

const verdict = () => b.evaluate("document.getElementById('verdict').getAttribute('data-verdict')");
const codes = () => b.evaluate("[...document.querySelectorAll('#reasons li')].map(l => l.dataset.code)");
const click = (sel) => b.evaluate("document.querySelector(" + JSON.stringify(sel) + ").click(); true");

test("page loads from file:// with no JS errors and shows the legit baseline", async () => {
  assert.equal(await verdict(), "ALLOW");
  assert.equal(await b.evaluate("document.querySelectorAll('.scn').length"), SCENARIOS.length);
  assert.deepEqual(b.errors, []);
});

test("clicking every scenario button shows the expected verdict and reason codes", async () => {
  for (const s of SCENARIOS) {
    await click("#scn-" + s.id);
    assert.equal(await verdict(), s.expect, s.id);
    const cs = await codes();
    for (const c of s.expectCodes) assert.ok(cs.includes(c), s.id + " missing " + c + " got " + cs);
  }
});

test("Run all renders the scoreboard: all attacks blocked, all legit allowed", async () => {
  await click("#run-all");
  const sb = await b.evaluate("(() => { const e = document.getElementById('scoreboard'); return [e.dataset.blocked, e.dataset.attacks, e.dataset.allowed, e.dataset.legit]; })()");
  const atk = SCENARIOS.filter((s) => s.attack).length;
  assert.deepEqual(sb, [String(atk), String(atk), String(SCENARIOS.length - atk), String(SCENARIOS.length - atk)]);
});

test("custom tx inspector: example approve tx is denied, garbage is TX_MALFORMED", async () => {
  await click("#load-example");
  await click("#inspect-btn");
  assert.equal(await verdict(), "DENY");
  assert.ok((await codes()).includes("UNLIMITED_APPROVE"));
  await b.evaluate("document.getElementById('tx-input').value = 'AAAA!!not-a-tx'; true");
  await click("#inspect-btn");
  assert.deepEqual(await codes(), ["TX_MALFORMED"]);
});

test("kill switch blocks the legit payment; invalid policy JSON is rejected", async () => {
  await b.evaluate("(() => { const k = document.getElementById('kill-switch'); k.checked = true; k.dispatchEvent(new Event('change')); return true; })()");
  await click("#scn-legit_payment");
  assert.equal(await verdict(), "DENY");
  assert.ok((await codes()).includes("KILL_SWITCH"));
  await b.evaluate("(() => { const k = document.getElementById('kill-switch'); k.checked = false; k.dispatchEvent(new Event('change')); return true; })()");
  await b.evaluate("document.getElementById('policy-input').value = JSON.stringify({ agent_wallet: 'x' }); true");
  await click("#apply-policy");
  assert.match(await b.evaluate("document.getElementById('policy-status').textContent"), /^rejected:/);
  await click("#scn-legit_payment");
  assert.equal(await verdict(), "ALLOW", "previous valid policy still in force");
});

test("audit chain verifies, then detects a tampered record", async () => {
  await click("#verify-btn");
  assert.equal(await b.evaluate("document.getElementById('audit-status').dataset.ok"), "true");
  await click("#tamper-btn");
  await click("#verify-btn");
  assert.equal(await b.evaluate("document.getElementById('audit-status').dataset.ok"), "false");
  assert.match(await b.evaluate("document.getElementById('audit-status').textContent"), /BROKEN at record 1/);
});

test("fully offline: zero network requests besides the file itself; screenshot saved", async () => {
  await click("#run-all");
  await click("#scn-unlimited_approve");
  const nonFile = await b.evaluate("performance.getEntriesByType('resource').map(e => e.name).filter(n => !n.startsWith('file:') && !n.startsWith('data:'))");
  assert.deepEqual(nonFile, []);
  const shot = await b.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  mkdirSync(join(root, "evidence"), { recursive: true });
  writeFileSync(join(root, "evidence/demo-screenshot.png"), Buffer.from(shot.data, "base64"));
  assert.ok(shot.data.length > 10000);
  assert.deepEqual(b.errors, []);
});
