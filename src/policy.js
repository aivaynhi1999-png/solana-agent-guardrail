// Human-owned policy: validated, normalized, immutable. Amounts are BigInt (lamports / token base units).
import { isPubkey } from "./base58.js";
import { U64_MAX } from "./bytes.js";

export class PolicyError extends Error {
  constructor(message) { super(message); this.name = "PolicyError"; }
}

/** Parse a non-negative u64 from number | numeric string | bigint. Rejects NaN, floats, negatives, overflow. */
export function toU64(v, field) {
  let x;
  if (typeof v === "bigint") x = v;
  else if (typeof v === "number") {
    if (!Number.isFinite(v) || !Number.isInteger(v)) throw new PolicyError(field + " must be a finite integer");
    if (!Number.isSafeInteger(v)) throw new PolicyError(field + " exceeds 2^53; pass it as a decimal string");
    x = BigInt(v);
  } else if (typeof v === "string" && /^[0-9]{1,20}$/.test(v.trim())) x = BigInt(v.trim());
  else throw new PolicyError(field + " must be a non-negative integer");
  if (x < 0n) throw new PolicyError(field + " must be >= 0");
  if (x > U64_MAX) throw new PolicyError(field + " exceeds u64 max");
  return x;
}

function keyList(v, field) {
  if (v === undefined) return [];
  if (!Array.isArray(v)) throw new PolicyError(field + " must be an array of base58 pubkeys");
  for (const k of v) if (!isPubkey(k)) throw new PolicyError(field + " contains invalid pubkey: " + String(k));
  return [...new Set(v)];
}

const DEFAULTS = {
  kill_switch: false,
  max_per_tx_lamports: 0,
  daily_budget_lamports: 0,
  min_reserve_lamports: 0,
  max_priority_fee_lamports: 1000000,
  max_tx_per_day: 50,
  cooldown_seconds: 0,
  max_instructions: 12,
  max_slippage_bps: 100,
  allow_durable_nonce: false,
  allow_authority_changes: false,
  allow_close_to_self: true,
  allow_unchecked_token_transfer: false,
  require_simulation_for_opaque_programs: true,
  require_agent_fee_payer: true,
  simulation_tolerance_lamports: 0,
  strict: false,
};

const KNOWN = new Set([...Object.keys(DEFAULTS), "agent_wallet", "allowed_programs", "denied_programs", "allowed_destinations",
  "allowed_token_accounts", "allowed_delegates", "token_limits", "allowed_tools", "value_tools", "name", "version", "notes"]);

/**
 * @param {object} raw policy JSON (snake_case keys)
 * @returns {Readonly<object>} normalized policy
 */
export function normalizePolicy(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new PolicyError("policy must be a JSON object");
  for (const k of Object.keys(raw)) if (!KNOWN.has(k)) throw new PolicyError("unknown policy field: " + k + " (typo? unknown fields are rejected, fail-closed)");
  const r = { ...DEFAULTS, ...raw };
  if (!isPubkey(r.agent_wallet)) throw new PolicyError("agent_wallet must be a base58 pubkey");
  const p = {
    name: typeof r.name === "string" ? r.name : "policy",
    agent_wallet: r.agent_wallet,
    kill_switch: r.kill_switch === true,
    max_per_tx_lamports: toU64(r.max_per_tx_lamports, "max_per_tx_lamports"),
    daily_budget_lamports: toU64(r.daily_budget_lamports, "daily_budget_lamports"),
    min_reserve_lamports: toU64(r.min_reserve_lamports, "min_reserve_lamports"),
    max_priority_fee_lamports: toU64(r.max_priority_fee_lamports, "max_priority_fee_lamports"),
    simulation_tolerance_lamports: toU64(r.simulation_tolerance_lamports, "simulation_tolerance_lamports"),
    max_tx_per_day: Number(toU64(r.max_tx_per_day, "max_tx_per_day")),
    cooldown_seconds: Number(toU64(r.cooldown_seconds, "cooldown_seconds")),
    max_instructions: Number(toU64(r.max_instructions, "max_instructions")),
    max_slippage_bps: Number(toU64(r.max_slippage_bps, "max_slippage_bps")),
    allowed_programs: keyList(r.allowed_programs, "allowed_programs"),
    denied_programs: keyList(r.denied_programs, "denied_programs"),
    allowed_destinations: keyList(r.allowed_destinations, "allowed_destinations"),
    allowed_token_accounts: keyList(r.allowed_token_accounts, "allowed_token_accounts"),
    allowed_delegates: keyList(r.allowed_delegates, "allowed_delegates"),
    token_limits: {},
    allowed_tools: Array.isArray(r.allowed_tools) ? r.allowed_tools.map(String) : null,
    value_tools: Array.isArray(r.value_tools) ? r.value_tools.map(String) : ["transfer", "send_sol", "send_token", "swap", "approve", "sign_transaction", "sign_and_send"],
  };
  for (const flag of ["allow_durable_nonce", "allow_authority_changes", "allow_close_to_self", "allow_unchecked_token_transfer", "require_simulation_for_opaque_programs", "require_agent_fee_payer", "strict"]) {
    if (typeof r[flag] !== "boolean") throw new PolicyError(flag + " must be boolean");
    p[flag] = r[flag];
  }
  if (p.max_slippage_bps > 10000) throw new PolicyError("max_slippage_bps must be <= 10000");
  if (p.daily_budget_lamports < p.max_per_tx_lamports) throw new PolicyError("daily_budget_lamports must be >= max_per_tx_lamports");
  const overlap = p.allowed_programs.filter((x) => p.denied_programs.includes(x));
  if (overlap.length) throw new PolicyError("program both allowed and denied: " + overlap.join(","));
  if (r.token_limits !== undefined) {
    if (typeof r.token_limits !== "object" || Array.isArray(r.token_limits)) throw new PolicyError("token_limits must be an object keyed by mint");
    for (const [mint, lim] of Object.entries(r.token_limits)) {
      if (!isPubkey(mint)) throw new PolicyError("token_limits has invalid mint " + mint);
      const per = toU64(lim.max_per_tx, "token_limits." + mint + ".max_per_tx");
      const day = toU64(lim.daily_budget, "token_limits." + mint + ".daily_budget");
      if (day < per) throw new PolicyError("token_limits." + mint + ".daily_budget must be >= max_per_tx");
      p.token_limits[mint] = Object.freeze({ max_per_tx: per, daily_budget: day, symbol: typeof lim.symbol === "string" ? lim.symbol : undefined });
    }
  }
  Object.freeze(p.token_limits);
  for (const k of ["allowed_programs", "denied_programs", "allowed_destinations", "allowed_token_accounts", "allowed_delegates", "value_tools"]) Object.freeze(p[k]);
  return Object.freeze(p);
}
