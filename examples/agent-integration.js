// How an agent framework puts the guardrail in front of its signer.
// Run: node examples/agent-integration.js   (offline; uses a MOCK signer that only records calls)
import { Guardrail, AuditLog, SCENARIOS, DEMO_POLICY } from "../src/index.js";

/** Wrap any signer so the guardrail decision is the ONLY path to a signature. */
export function guardSigner(signer, guardrail, getContext) {
  return {
    async signTransaction(base64Tx) {
      const ctx = getContext ? await getContext(base64Tx) : {};
      const decision = guardrail.evaluateTransaction(base64Tx, ctx);
      if (!decision.allowed) {
        const err = new Error("guardrail " + decision.verdict + ": " + decision.reasons.map((r) => r.code).join(", "));
        err.decision = decision;
        throw err;
      }
      return signer.signTransaction(base64Tx);
    },
  };
}

// --- demo with a mock signer --------------------------------------------------
const signed = [];
const mockSigner = { async signTransaction(tx) { signed.push(tx); return "MOCK_SIGNED"; } };
const guardrail = new Guardrail(DEMO_POLICY, { audit: new AuditLog(), now: () => Date.parse("2026-12-15T06:00:00Z") });
// In production getContext would call ReadOnlyRpc.getBalance + ReadOnlyRpc.simulate.
const wallet = guardSigner(mockSigner, guardrail, async () => ({ balanceLamports: 1000000000n }));

const results = [];
for (const id of ["legit_payment", "drain_wallet", "unlimited_approve"]) {
  try {
    await wallet.signTransaction(SCENARIOS.find((s) => s.id === id).payload());
    results.push(id + ": signed");
  } catch (e) {
    results.push(id + ": blocked (" + e.message + ")");
  }
}
console.log(results.join("\n"));
console.log("signer was called " + signed.length + " time(s)");
