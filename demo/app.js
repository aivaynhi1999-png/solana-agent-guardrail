// Web demo UI. Bundled with the engine into one offline HTML file (docs/index.html) by scripts/build-demo.js.
import { Guardrail, AuditLog, verifyAudit, SCENARIOS, runScenario, DEMO_POLICY, decodeTransaction, normalizePolicy } from "../src/index.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
const fmt = (v) => (typeof v === "bigint" ? v.toString() : v);
const sol = (lamports) => (Number(lamports) / 1e9).toLocaleString("en-US", { maximumFractionDigits: 9 }) + " SOL";
const state = { policyRaw: structuredClone(DEMO_POLICY), audit: new AuditLog(), killSwitch: false };

function currentPolicy() { return { ...state.policyRaw, kill_switch: state.killSwitch }; }
function newGuardrail() { return new Guardrail(currentPolicy(), { audit: state.audit, now: () => Date.parse("2026-12-15T06:00:00Z") }); }

function renderDecision(title, story, payload, d, expect) {
  const v = d.verdict;
  $("verdict").textContent = v;
  $("verdict").className = "verdict v-" + v.toLowerCase();
  $("verdict").setAttribute("data-verdict", v);
  $("result-title").textContent = title;
  $("result-story").textContent = story || "";
  $("expect").textContent = expect ? (expect === v ? "matches expected " + expect : "expected " + expect + " (policy edited?)") : "";
  $("reasons").innerHTML = d.reasons.length
    ? d.reasons.map((r) => '<li class="sev-' + r.severity + '" data-code="' + esc(r.code) + '"><b>' + esc(r.code) + '</b> <span class="sev">' + esc(r.severity) + "</span>" + (r.instruction !== undefined ? ' <span class="ixn">ix ' + r.instruction + "</span>" : "") + "<br><small>" + esc(r.message) + "</small></li>").join("")
    : '<li class="ok" data-code="NONE">All rules passed. Safe to hand to the signer.</li>';
  const s = d.summary || {};
  const rows = [];
  if (s.instructions) {
    $("instructions").innerHTML = "<tr><th>#</th><th>program</th><th>type</th><th>detail</th><th>agent signs</th></tr>" + s.instructions.map((i) => {
      const detail = ["lamports", "amount", "to", "destination", "delegate", "newAuthority", "authorityType", "owner", "units", "microLamports", "text"].filter((k) => i[k] !== undefined).map((k) => k + "=" + esc(String(i[k]).length > 14 && k !== "text" ? String(i[k]).slice(0, 6) + "..." + String(i[k]).slice(-4) : i[k])).join(" ");
      return "<tr><td>" + i.index + "</td><td>" + esc(i.programName || i.program.slice(0, 8) + "...") + "</td><td>" + esc(i.type) + "</td><td><code>" + detail + "</code></td><td>" + (i.agentSigns ? "yes" : "") + "</td></tr>";
    }).join("");
    if (s.fee) rows.push("fee " + sol(s.fee.totalLamports) + " (priority " + sol(s.fee.priorityLamports) + ")");
    rows.push("SOL outflow " + sol(s.solOutflowLamports));
    for (const [m, a] of Object.entries(s.tokenOutflows || {})) rows.push("token outflow " + a + " base units of " + m.slice(0, 4) + "...");
    if (s.simulatedOutflowLamports !== undefined) rows.push("simulated outflow " + sol(s.simulatedOutflowLamports));
    if (s.version !== undefined) rows.push("tx v" + s.version + ", " + s.size + " bytes");
  } else {
    $("instructions").innerHTML = "";
    if (s.slippageBps !== undefined) rows.push("slippage " + s.slippageBps + " bps");
    if (s.tool) rows.push("tool " + s.tool);
  }
  $("summary").textContent = rows.join("  |  ");
  $("payload").textContent = typeof payload === "string" ? payload : JSON.stringify(payload, (k, x) => (typeof x === "bigint" ? x.toString() : x), 2);
  renderAudit();
}

function renderAudit() {
  const lines = state.audit.lines();
  $("audit-count").textContent = String(lines.length);
  $("audit-list").innerHTML = lines.slice(-8).reverse().map((l) => { const r = JSON.parse(l); return "<li><code>#" + r.seq + " " + esc(r.kind) + " " + esc(r.verdict) + " " + esc((r.codes || []).join(",")) + " " + r.hash.slice(0, 12) + "...</code></li>"; }).join("");
}

function runOne(id) {
  const s = SCENARIOS.find((x) => x.id === id);
  const r = runScenario(s, { guardrail: newGuardrail() });
  renderDecision(s.title, s.story + (r.decision.steps ? "  Sequence: " + r.decision.steps.join(" -> ") : ""), s.payload(), r.decision, state.killSwitch ? null : s.expect);
  document.querySelectorAll(".scn").forEach((b) => b.classList.toggle("active", b.dataset.scenario === id));
  return r;
}

function runAll() {
  const results = SCENARIOS.map((s) => runScenario(s, { guardrail: newGuardrail() }));
  const attacks = results.filter((r) => r.scenario.attack), legit = results.filter((r) => !r.scenario.attack);
  const blocked = attacks.filter((r) => r.decision.verdict === "DENY").length;
  const allowed = legit.filter((r) => r.decision.verdict === "ALLOW").length;
  const sb = $("scoreboard");
  sb.setAttribute("data-blocked", String(blocked));
  sb.setAttribute("data-attacks", String(attacks.length));
  sb.setAttribute("data-allowed", String(allowed));
  sb.setAttribute("data-legit", String(legit.length));
  sb.innerHTML = "<b>" + blocked + "/" + attacks.length + "</b> attacks blocked &middot; <b>" + allowed + "/" + legit.length + "</b> legit actions allowed" +
    '<ul class="grid">' + results.map((r) => '<li class="' + (r.decision.verdict === "ALLOW" ? "g-allow" : r.decision.verdict === "DENY" ? "g-deny" : "g-review") + '" data-id="' + r.scenario.id + '" data-verdict="' + r.decision.verdict + '">' + esc(r.decision.verdict) + " &middot; " + esc(r.scenario.title.replace(/^(Attack|Legit): /, "")) + "</li>").join("") + "</ul>";
  renderAudit();
  return results;
}

function inspectCustom() {
  const raw = $("tx-input").value.trim();
  const bal = $("balance-input").value.trim();
  const g = newGuardrail();
  const ctx = {};
  if (bal) ctx.balanceLamports = bal;
  const d = g.evaluateTransaction(raw, ctx);
  renderDecision("Your transaction", "Decoded from the raw bytes you pasted. Nothing was signed or sent.", raw, d, null);
}

function applyPolicy() {
  try {
    const p = JSON.parse($("policy-input").value);
    normalizePolicy(p);
    state.policyRaw = p;
    $("policy-status").textContent = "policy applied";
    $("policy-status").className = "ok";
  } catch (e) {
    $("policy-status").textContent = "rejected: " + e.message;
    $("policy-status").className = "err";
  }
}

function verifyChain() {
  const v = verifyAudit(state.audit.lines());
  $("audit-status").textContent = v.ok ? "chain VERIFIED (" + v.records + " records)" : "chain BROKEN at record " + v.firstBadLine + ": " + v.error;
  $("audit-status").className = v.ok ? "ok" : "err";
  $("audit-status").setAttribute("data-ok", String(v.ok));
  return v;
}

function tamper() {
  if (!state.audit.records.length) runAll();
  const rec = JSON.parse(state.audit.records[0]);
  rec.verdict = rec.verdict === "ALLOW" ? "DENY" : "ALLOW";
  state.audit.records[0] = JSON.stringify(rec);
  $("audit-status").textContent = "record #1 verdict was silently flipped - now click Verify";
  $("audit-status").className = "warn";
  renderAudit();
}

function init() {
  const legit = SCENARIOS.filter((s) => !s.attack), atk = SCENARIOS.filter((s) => s.attack);
  const btn = (s) => '<button class="scn ' + (s.attack ? "atk" : "leg") + '" data-scenario="' + s.id + '" id="scn-' + s.id + '">' + esc(s.title.replace(/^(Attack|Legit): /, "")) + "</button>";
  $("legit-list").innerHTML = legit.map(btn).join("");
  $("attack-list").innerHTML = atk.map(btn).join("");
  document.querySelectorAll(".scn").forEach((b) => b.addEventListener("click", () => runOne(b.dataset.scenario)));
  $("run-all").addEventListener("click", runAll);
  $("inspect-btn").addEventListener("click", inspectCustom);
  $("policy-input").value = JSON.stringify(DEMO_POLICY, null, 2);
  $("apply-policy").addEventListener("click", applyPolicy);
  $("kill-switch").addEventListener("change", (e) => { state.killSwitch = e.target.checked; $("ks-label").textContent = state.killSwitch ? "KILL SWITCH ON" : "kill switch off"; });
  $("verify-btn").addEventListener("click", verifyChain);
  $("tamper-btn").addEventListener("click", tamper);
  $("load-example").addEventListener("click", () => { $("tx-input").value = SCENARIOS.find((s) => s.id === "unlimited_approve").payload(); $("balance-input").value = "1000000000"; });
  $("n-scenarios").textContent = String(SCENARIOS.length);
  runOne("legit_payment");
  document.body.setAttribute("data-ready", "1");
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
