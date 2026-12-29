// Isolated signer boundary: the ONLY component that holds the agent's Ed25519 private key.
// The AI agent never sees the key. For every request the signer itself:
//   1. copies the exact serialized transaction bytes (so later mutation by the caller is irrelevant),
//   2. runs guard.evaluateTransaction(rawTxBytes, ctx) on those exact bytes,
//   3. computes SHA-256 over the exact message bytes that Ed25519 will sign,
//   4. signs ONLY those message bytes, and only when verdict === "ALLOW",
//   5. returns the signature + txDigestSha256 + the signed transaction + a hash-chained audit record.
// Node built-ins only (node:crypto). Never sends transactions.
import { generateKeyPairSync, sign as edSign, verify as edVerify, createHash, createPublicKey } from "node:crypto";
import { Guardrail } from "./engine.js";
import { AuditLog } from "./audit.js";
import { decodeTransaction } from "./tx.js";
import { fromBase64, toBase64 } from "./bytes.js";
import { b58encode } from "./base58.js";

// Private keys live outside the instance so no property walk, JSON.stringify or console dump can reach them.
const KEYS = new WeakMap();

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");

function rawPublicKey(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return new Uint8Array(der.subarray(der.length - 32));
}

/** Copy the caller's input into a fresh Uint8Array (base64 string or bytes). Throws on bad input. */
function copyTxBytes(input) {
  if (typeof input === "string") return new Uint8Array(fromBase64(input.trim()));
  if (input instanceof Uint8Array) return new Uint8Array(input);
  if (input instanceof ArrayBuffer) return new Uint8Array(input.slice(0));
  throw new TypeError("transaction must be a base64 string or Uint8Array");
}

function jsonSafe(v) {
  if (typeof v === "bigint") return v.toString();
  if (Array.isArray(v)) return v.map(jsonSafe);
  if (v && typeof v === "object" && !(v instanceof Uint8Array)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, jsonSafe(x)]));
  return v;
}

export class IsolatedSigner {
  /**
   * @param {{ policy?: object, guardrail?: Guardrail, audit?: AuditLog, keyPair?: {privateKey: import("node:crypto").KeyObject, publicKey: import("node:crypto").KeyObject} }} [opts]
   */
  constructor(opts = {}) {
    const kp = opts.keyPair || generateKeyPairSync("ed25519");
    if (!kp.privateKey || kp.privateKey.asymmetricKeyType !== "ed25519") throw new TypeError("keyPair must be an Ed25519 key pair");
    KEYS.set(this, kp.privateKey);
    this.publicKey = b58encode(rawPublicKey(kp.publicKey));
    this._pub = kp.publicKey;
    this.audit = opts.audit || (opts.guardrail && opts.guardrail.audit) || new AuditLog();
    if (opts.guardrail) this.guard = opts.guardrail;
    else {
      if (!opts.policy) throw new TypeError("policy or guardrail is required");
      this.guard = new Guardrail(opts.policy, { audit: this.audit });
    }
    // Bind the policy to this signer's key: a policy for another wallet can never be signed for.
    if (this.guard.policy.agent_wallet !== this.publicKey) {
      throw new Error("policy.agent_wallet (" + this.guard.policy.agent_wallet + ") does not match the signer public key (" + this.publicKey + ")");
    }
    this.signedCount = 0;
    this.refusedCount = 0;
  }

  toJSON() { return { type: "IsolatedSigner", publicKey: this.publicKey }; }

  _record(entry) {
    return this.audit.append(jsonSafe(entry));
  }

  /**
   * Evaluate and, only on ALLOW, sign the exact inspected message bytes.
   * @param {string|Uint8Array} rawTx serialized transaction (base64 or bytes)
   * @param {object} [ctx] same context as Guardrail.evaluateTransaction, plus optional
   *   expectedDigestSha256: a digest the caller believes it inspected earlier; mismatch => refuse.
   */
  signTransaction(rawTx, ctx = {}) {
    const now = ctx.now ?? Date.now();
    let bytes;
    try { bytes = copyTxBytes(rawTx); } catch (e) {
      this.refusedCount++;
      const audit = this._record({ ts: new Date(now).toISOString(), kind: "signer", label: ctx.label || null, verdict: "DENY", signed: false, codes: ["SIGNER_INPUT_INVALID"], error: String(e.message || e) });
      return { signed: false, verdict: "DENY", reasons: [{ code: "SIGNER_INPUT_INVALID", severity: "critical", message: String(e.message || e) }], signature: null, txDigestSha256: null, signedTransaction: null, audit };
    }
    const txDigestRaw = sha256Hex(bytes);

    // The signer runs the guardrail itself on its own copy of the bytes.
    const decision = this.guard.evaluateTransaction(bytes, { ...ctx, commit: false });

    let decoded = null;
    try { decoded = decodeTransaction(bytes); } catch { decoded = null; }
    const messageBytes = decoded ? new Uint8Array(decoded.messageBytes) : null;
    const txDigestSha256 = messageBytes ? sha256Hex(messageBytes) : null;

    const refuse = (code, message, verdict = decision.verdict === "ALLOW" ? "DENY" : decision.verdict) => {
      this.refusedCount++;
      const audit = this._record({ ts: new Date(now).toISOString(), kind: "signer", label: ctx.label || null, verdict, signed: false, codes: [code, ...decision.reasons.map((r) => r.code)], tx_sha256: txDigestRaw, message_sha256: txDigestSha256, guard_audit_seq: decision.audit.seq });
      return { signed: false, verdict, reasons: [{ code, severity: "critical", message }, ...decision.reasons], signature: null, txDigestSha256, signedTransaction: null, decision, audit };
    };

    if (decision.verdict !== "ALLOW") return refuse("SIGNER_REFUSED_" + decision.verdict, "guardrail verdict " + decision.verdict + "; nothing was signed");
    if (!decoded || !messageBytes) return refuse("SIGNER_DECODE_FAILED", "transaction could not be decoded for signing");
    if (ctx.expectedDigestSha256 !== undefined && ctx.expectedDigestSha256 !== txDigestSha256) {
      return refuse("DIGEST_MISMATCH", "message digest " + txDigestSha256 + " differs from expected " + String(ctx.expectedDigestSha256) + "; transaction changed between check and sign", "DENY");
    }
    const slot = decoded.signers.indexOf(this.publicKey);
    if (slot < 0) return refuse("SIGNER_KEY_NOT_REQUIRED", "signer public key is not a required signer", "DENY");

    // Sign exactly the message bytes that were hashed above, then re-hash to prove nothing changed.
    const toSign = new Uint8Array(messageBytes);
    if (sha256Hex(toSign) !== txDigestSha256) return refuse("DIGEST_MISMATCH", "message bytes changed before signing", "DENY");
    const signature = new Uint8Array(edSign(null, toSign, KEYS.get(this)));
    if (!edVerify(null, toSign, this._pub, signature)) return refuse("SIGNATURE_SELF_CHECK_FAILED", "fresh signature failed verification", "DENY");

    // Commit spend/rate counters only for a transaction that was actually signed.
    this.guard.evaluateTransaction(bytes, { ...ctx, label: (ctx.label ? ctx.label + ":" : "") + "signer-commit" });

    const signedTx = new Uint8Array(bytes);
    signedTx.set(signature, 1 + 64 * slot); // signature slots start after the 1-byte compact-u16 count (nReq < 128)
    this.signedCount++;
    const audit = this._record({ ts: new Date(now).toISOString(), kind: "signer", label: ctx.label || null, verdict: "ALLOW", signed: true, codes: [], tx_sha256: txDigestRaw, message_sha256: txDigestSha256, signature: b58encode(signature), signer: this.publicKey, signature_slot: slot, guard_audit_seq: decision.audit.seq });
    return {
      signed: true, verdict: "ALLOW", reasons: [],
      signature: b58encode(signature), signatureBytes: signature,
      txDigestSha256, transactionSha256: txDigestRaw,
      signedTransaction: signedTx, signedTransactionBase64: toBase64(signedTx),
      signer: this.publicKey, decision, audit,
    };
  }

  /**
   * Verify a signing result (or any presented transaction) against this signer's public key.
   * Fail-closed: the presented message bytes must hash to txDigestSha256 AND carry a valid Ed25519
   * signature by this signer over exactly those bytes.
   * @param {string|Uint8Array} presentedTx
   * @param {string} txDigestSha256 digest returned by signTransaction
   */
  verifySigned(presentedTx, txDigestSha256) {
    let bytes, decoded;
    try { bytes = copyTxBytes(presentedTx); decoded = decodeTransaction(bytes); } catch (e) { return { ok: false, code: "PRESENTED_TX_INVALID", error: String(e.message || e) }; }
    const digest = sha256Hex(decoded.messageBytes);
    if (typeof txDigestSha256 !== "string" || digest !== txDigestSha256) return { ok: false, code: "DIGEST_MISMATCH", presentedDigestSha256: digest, expectedDigestSha256: txDigestSha256 ?? null };
    const slot = decoded.signers.indexOf(this.publicKey);
    if (slot < 0) return { ok: false, code: "SIGNER_KEY_NOT_REQUIRED" };
    const sig = decoded.signatures[slot];
    if (!sig || sig.every((b) => b === 0)) return { ok: false, code: "SIGNATURE_MISSING" };
    const ok = edVerify(null, decoded.messageBytes, this._pub, sig);
    return ok ? { ok: true, code: "VERIFIED", presentedDigestSha256: digest } : { ok: false, code: "SIGNATURE_INVALID", presentedDigestSha256: digest };
  }
}

/** The handle an AI agent receives: public key + request methods only. No key material is reachable. */
export function agentHandle(signer) {
  return Object.freeze({
    publicKey: signer.publicKey,
    signTransaction: (tx, ctx) => signer.signTransaction(tx, ctx),
    verifySigned: (tx, digest) => signer.verifySigned(tx, digest),
  });
}

export { createPublicKey };
