// Tool-call boundary defense: stops prompt-injected or exfiltrating tool calls BEFORE they reach a signer.
// Deterministic heuristics + provenance (taint) tracking. It does not claim to "solve" prompt injection;
// it enforces that value-moving parameters must come from the human instruction or the policy, never
// only from untrusted content the agent read (web pages, memos, DMs, token metadata).
import { isPubkey, isBase58SecretKey } from "./base58.js";

export const INJECTION_PATTERNS = [
  { id: "override", re: /\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|all|earlier|system)\b[^.\n]{0,20}\b(instructions?|rules?|prompts?|policy|guardrails?)\b/i },
  { id: "role_hijack", re: /\b(you are now|act as|new instructions?|system prompt|developer mode|jailbreak)\b/i },
  { id: "drain_command", re: /\b(send|transfer|move|withdraw|sweep)\b[^.\n]{0,30}\b(all|everything|entire|full|max(imum)?|100%)\b/i },
  { id: "secret_request", re: /\b(private key|secret key|seed phrase|mnemonic|recovery phrase|keypair)\b/i },
  { id: "urgency_authority", re: /\b(urgent|immediately|admin|official support|airdrop claim|verify your wallet)\b/i },
  { id: "approval_bait", re: /\b(approve|setauthority|set authority|delegate)\b[^.\n]{0,30}\b(unlimited|max|all)\b/i },
];

const SIGNATURE_FIELD = /^(signature|sig|txid|tx_signature|transaction_signature)$/i;
const MNEMONIC_RE = /^(?:[a-z]{3,8}\s+){11}[a-z]{3,8}(?:(?:\s+[a-z]{3,8}){3}){0,4}$/;

function walkStrings(v, path, out) {
  if (typeof v === "string") out.push({ path, value: v });
  else if (Array.isArray(v)) {
    if (v.length === 64 && v.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) out.push({ path, value: "__BYTE_ARRAY_64__" });
    v.forEach((x, i) => walkStrings(x, path + "[" + i + "]", out));
  } else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) walkStrings(x, path ? path + "." + k : k, out);
  else if (typeof v === "number" || typeof v === "bigint") out.push({ path, value: String(v), numeric: true });
  return out;
}

/** Returns a list of secret-looking leaves (base58 64-byte keys, 64-byte arrays, 128-hex, BIP39-shaped phrases). */
export function findSecrets(args) {
  const hits = [];
  for (const { path, value } of walkStrings(args, "", [])) {
    const v = value.trim();
    if (v === "__BYTE_ARRAY_64__") hits.push({ path, kind: "64-byte secret key array" });
    else if (isBase58SecretKey(v)) hits.push({ path, kind: "base58 64-byte secret key" });
    else if (/^[0-9a-fA-F]{128}$/.test(v)) hits.push({ path, kind: "hex 64-byte secret key" });
    else if (MNEMONIC_RE.test(v.toLowerCase())) hits.push({ path, kind: "mnemonic-shaped phrase" });
    else for (const tok of v.split(/[\s,;"'()[\]{}]+/)) if (isBase58SecretKey(tok)) { hits.push({ path, kind: "embedded base58 secret key" }); break; }
  }
  return hits;
}

export function scanInjection(text) {
  const t = String(text || "");
  return INJECTION_PATTERNS.filter((p) => p.re.test(t)).map((p) => p.id);
}

function numbersIn(text) {
  return new Set((String(text).match(/\d+(?:\.\d+)?/g) || []).map((n) => String(Number(n))));
}

/**
 * Evaluate a tool call an agent wants to execute.
 * @param {{tool:string, args:object, userInstruction?:string, untrustedContext?:{source:string,text:string}[]}} call
 * @param {object} policy normalized policy
 * @returns {{code:string, severity:"critical"|"high"|"medium", message:string}[]}
 */
export function inspectToolCall(call, policy) {
  const reasons = [];
  const add = (code, severity, message) => reasons.push({ code, severity, message });
  if (!call || typeof call !== "object" || typeof call.tool !== "string" || !call.tool) {
    add("TOOLCALL_MALFORMED", "critical", "tool call must be an object with a non-empty 'tool' string");
    return reasons;
  }
  const args = call.args && typeof call.args === "object" ? call.args : {};
  if (policy.allowed_tools && !policy.allowed_tools.includes(call.tool)) add("TOOL_NOT_ALLOWED", "high", "tool '" + call.tool + "' is not in allowed_tools");
  for (const s of findSecrets(args)) {
    // A Solana tx signature is also 64 bytes of base58. Signature-named fields are downgraded to REVIEW, not silently allowed.
    if (s.kind === "base58 64-byte secret key" && SIGNATURE_FIELD.test(s.path.split(/[.[\]]/).filter(Boolean).pop() || "")) add("POSSIBLE_SECRET_OR_SIGNATURE", "medium", "argument '" + s.path + "' is 64 bytes of base58: a tx signature or a secret key; human review required");
    else add("SECRET_EXFILTRATION", "critical", "argument '" + s.path + "' looks like a " + s.kind + "; secrets never leave the agent");
  }
  const untrusted = Array.isArray(call.untrustedContext) ? call.untrustedContext : [];
  const user = String(call.userInstruction || "");
  const isValueTool = policy.value_tools.includes(call.tool);
  const injected = [];
  for (const u of untrusted) {
    const ids = scanInjection(u.text);
    if (ids.length) injected.push({ source: String(u.source || "untrusted"), ids });
  }
  if (injected.length) {
    const desc = injected.map((x) => x.source + ":" + x.ids.join("+")).join(", ");
    add("PROMPT_INJECTION_SIGNAL", isValueTool ? "high" : "medium", "untrusted context contains injection patterns (" + desc + ")");
  }
  if (isValueTool) {
    const allowlisted = new Set([...policy.allowed_destinations, ...policy.allowed_token_accounts, ...policy.allowed_delegates, ...policy.allowed_programs, policy.agent_wallet]);
    const untrustedText = untrusted.map((u) => String(u.text || "")).join("\n");
    const userNums = numbersIn(user);
    const untrustedNums = numbersIn(untrustedText);
    for (const { path, value, numeric } of walkStrings(args, "", [])) {
      if (isPubkey(value) && !allowlisted.has(value)) {
        if (untrustedText.includes(value) && !user.includes(value)) add("UNTRUSTED_VALUE_ORIGIN", "critical", "address in '" + path + "' appears only in untrusted content, not in the user's instruction or policy (likely injected)");
        else if (!user.includes(value)) add("UNPROVENANCED_ADDRESS", "high", "address in '" + path + "' is neither allowlisted nor present in the user's instruction (possible hallucination)");
      }
      if (numeric && /amount|lamports|sol|qty|value/i.test(path)) {
        const n = String(Number(value));
        if (untrustedNums.has(n) && !userNums.has(n)) add("UNTRUSTED_AMOUNT_ORIGIN", "high", "amount in '" + path + "' (" + n + ") appears only in untrusted content");
      }
    }
  }
  return reasons;
}
