// The guardrail engine: decodes what the agent is about to sign and enforces the human policy.
// Pure and deterministic given (policy, ledger, input, ctx). Never signs, never sends.
import { decodeTransaction, TxDecodeError } from "./tx.js";
import { decodeInstruction } from "./decode.js";
import { normalizePolicy, toU64 } from "./policy.js";
import { inspectToolCall, scanInjection } from "./injection.js";
import { AuditLog } from "./audit.js";
import { PROGRAMS, ALWAYS_ALLOWED, TRANSPARENT_PROGRAMS } from "./programs.js";
import { isPubkey } from "./base58.js";
import { U64_MAX, sha256Hex, canonicalJson, toHex } from "./bytes.js";

export const WSOL_MINT = "So11111111111111111111111111111111111111112";
export const LAMPORTS_PER_SIGNATURE = 5000n;
export const DEFAULT_CU_PER_INSTRUCTION = 200000n;
export const MAX_CU = 1400000n;
const SEVERITY_RANK = { critical: 3, high: 2, medium: 1, info: 0 };

function dayKey(ms) { return new Date(ms).toISOString().slice(0, 10); }

function verdictOf(reasons, strict) {
  if (reasons.some((r) => r.severity === "critical" || r.severity === "high")) return "DENY";
  if (reasons.some((r) => r.severity === "medium")) return strict ? "DENY" : "REVIEW";
  return "ALLOW";
}

function optU64(v, field) { return v === undefined || v === null ? null : toU64(v, field); }

export class Guardrail {
  /**
   * @param {object} policy raw or normalized policy
   * @param {{ audit?: AuditLog, now?: () => number }} [opts]
   */
  constructor(policy, opts = {}) {
    this.policy = Object.isFrozen(policy) && typeof policy.max_per_tx_lamports === "bigint" ? policy : normalizePolicy(policy);
    this.audit = opts.audit || new AuditLog();
    this.clock = opts.now || (() => Date.now());
    this.ledger = { day: null, spentLamports: 0n, tokenSpent: {}, txCount: 0, lastAllowedAt: null };
  }

  _roll(now) {
    const d = dayKey(now);
    if (this.ledger.day !== d) this.ledger = { day: d, spentLamports: 0n, tokenSpent: {}, txCount: 0, lastAllowedAt: this.ledger.lastAllowedAt };
  }

  _rateRules(now, add) {
    const p = this.policy;
    if (this.ledger.txCount >= p.max_tx_per_day) add("DAILY_TX_COUNT", "high", "daily transaction count limit reached (" + p.max_tx_per_day + ")");
    if (p.cooldown_seconds > 0 && this.ledger.lastAllowedAt !== null && now - this.ledger.lastAllowedAt < p.cooldown_seconds * 1000) {
      add("COOLDOWN", "high", "cooldown active: " + Math.ceil((p.cooldown_seconds * 1000 - (now - this.ledger.lastAllowedAt)) / 1000) + "s remaining");
    }
  }

  _spendRules(sol, tokens, add) {
    const p = this.policy;
    if (sol > p.max_per_tx_lamports) add("PER_TX_LIMIT", "high", "SOL outflow " + sol + " lamports exceeds per-tx cap " + p.max_per_tx_lamports);
    if (this.ledger.spentLamports + sol > p.daily_budget_lamports) add("DAILY_BUDGET", "high", "daily SOL budget exceeded: spent " + this.ledger.spentLamports + " + " + sol + " > " + p.daily_budget_lamports);
    for (const [mint, amt] of Object.entries(tokens)) {
      const lim = p.token_limits[mint];
      if (!lim) { add("TOKEN_MINT_NOT_ALLOWED", "high", "mint " + mint + " has no token_limits entry"); continue; }
      if (amt > lim.max_per_tx) add("TOKEN_PER_TX_LIMIT", "high", "token outflow " + amt + " exceeds per-tx cap " + lim.max_per_tx + " for " + (lim.symbol || mint));
      const spent = this.ledger.tokenSpent[mint] || 0n;
      if (spent + amt > lim.daily_budget) add("TOKEN_DAILY_BUDGET", "high", "daily token budget exceeded for " + (lim.symbol || mint));
    }
  }

  _finish(kind, inputDigest, reasons, summary, ctx, now, onAllow) {
    reasons.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    const verdict = verdictOf(reasons, this.policy.strict);
    if (verdict === "ALLOW" && ctx.commit !== false) onAllow();
    const audit = this.audit.append({
      ts: new Date(now).toISOString(), kind, label: ctx.label || null, input_sha256: inputDigest, verdict,
      codes: reasons.map((r) => r.code), policy: this.policy.name,
    });
    return { verdict, allowed: verdict === "ALLOW", reasons, summary, audit, mode: "READ_ONLY_NO_SIGNATURE" };
  }

  /**
   * Inspect a serialized transaction the agent wants signed.
   * @param {string|Uint8Array} tx base64 or bytes
   * @param {{ balanceLamports?: number|string|bigint, simulation?: {err?:any, preLamports?:any, postLamports?:any, tokenOutflows?: Record<string, any>}, resolvedLookups?: Record<string,string[]>, now?: number, commit?: boolean, label?: string }} [ctx]
   */
  evaluateTransaction(tx, ctx = {}) {
    const p = this.policy;
    const now = ctx.now ?? this.clock();
    this._roll(now);
    const reasons = [];
    const add = (code, severity, message, instruction) => reasons.push(instruction === undefined ? { code, severity, message } : { code, severity, message, instruction });
    let digest;
    try { digest = typeof tx === "string" ? sha256Hex(tx.trim()) : sha256Hex(tx); } catch { digest = sha256Hex(String(tx)); }
    const summary = { solOutflowLamports: 0n, tokenOutflows: {}, fee: null, programs: [], instructions: [] };
    if (p.kill_switch) add("KILL_SWITCH", "critical", "kill switch is ON: all agent transactions are blocked");

    let decoded;
    try {
      decoded = decodeTransaction(tx, { resolvedLookups: ctx.resolvedLookups });
    } catch (e) {
      add("TX_MALFORMED", "critical", (e instanceof TxDecodeError ? "" : "unexpected: ") + String(e.message || e));
      return this._finish("transaction", digest, reasons, summary, ctx, now, () => {});
    }
    const agent = p.agent_wallet;
    summary.version = decoded.version;
    summary.size = decoded.size;
    summary.feePayer = decoded.feePayer;
    summary.signers = decoded.signers;
    if (decoded.unresolvedLookups.length) add("LOOKUP_UNRESOLVED", "high", "v0 transaction loads accounts from " + decoded.unresolvedLookups.length + " address lookup table(s) that were not resolved; accounts are unknown (pass resolvedLookups from getAccountInfo)");
    if (!decoded.signers.includes(agent)) add("AGENT_NOT_SIGNER", "high", "agent wallet is not a required signer of this transaction");
    if (p.require_agent_fee_payer && decoded.feePayer !== agent) add("FEE_PAYER_MISMATCH", "medium", "fee payer " + decoded.feePayer + " is not the agent wallet");
    if (decoded.instructions.length > p.max_instructions) add("TOO_MANY_INSTRUCTIONS", "high", decoded.instructions.length + " instructions > max_instructions " + p.max_instructions);
    if (decoded.instructions.length === 0) add("EMPTY_TRANSACTION", "medium", "transaction has no instructions");

    let sol = 0n;
    const tokens = {};
    let cuLimit = null, cuPrice = null, nonCb = 0, needsSimulation = false;
    const addToken = (mint, amt) => { tokens[mint] = (tokens[mint] || 0n) + amt; };
    const allowedDest = new Set(p.allowed_destinations);
    const allowedTokAcc = new Set(p.allowed_token_accounts);

    for (const ix of decoded.instructions) {
      const i = ix.index;
      const d = decodeInstruction(ix);
      const signerHere = ix.accounts.some((a) => a.pubkey === agent && a.isSigner);
      const info = { index: i, program: ix.programId, programName: d.programName, type: d.decoded ? d.decoded.type : (d.opaque ? "opaque" : "undecodable"), accounts: ix.accounts.length, dataBytes: ix.data.length, agentSigns: signerHere };
      summary.instructions.push(info);
      if (!summary.programs.includes(ix.programId)) summary.programs.push(ix.programId);
      if (ix.programId !== PROGRAMS.COMPUTE_BUDGET) nonCb++;

      if (p.denied_programs.includes(ix.programId)) add("PROGRAM_DENIED", "critical", "program " + ix.programId + " is on the denylist", i);
      else if (!ALWAYS_ALLOWED.has(ix.programId) && !p.allowed_programs.includes(ix.programId)) add("PROGRAM_NOT_ALLOWED", "high", "program " + (d.programName || ix.programId) + " is not allowlisted", i);
      if (d.error) { add("INSTRUCTION_UNDECODABLE", "high", (d.programName || ix.programId) + " instruction could not be decoded: " + d.error, i); continue; }

      if (d.opaque) {
        if (signerHere || ix.accounts.some((a) => a.pubkey === agent && a.isWritable)) {
          if (!p.allowed_programs.includes(ix.programId)) add("SIGNER_EXPOSED_TO_UNKNOWN_PROGRAM", "critical", "agent wallet is passed as signer/writable to an unknown program, which could CPI-drain it", i);
          else needsSimulation = true;
        }
        continue;
      }
      const x = d.decoded;
      Object.assign(info, pickInfo(x));
      switch (ix.programId) {
        case PROGRAMS.COMPUTE_BUDGET:
          if (x.type === "setComputeUnitLimit") { if (cuLimit !== null) add("DUPLICATE_COMPUTE_BUDGET", "high", "duplicate SetComputeUnitLimit", i); cuLimit = BigInt(x.units); }
          if (x.type === "setComputeUnitPrice") { if (cuPrice !== null) add("DUPLICATE_COMPUTE_BUDGET", "high", "duplicate SetComputeUnitPrice", i); cuPrice = x.microLamports; }
          break;
        case PROGRAMS.SYSTEM:
          if (["transfer", "transferWithSeed", "createAccount", "createAccountWithSeed"].includes(x.type) && (x.from === agent || x.base === agent)) {
            sol += x.lamports;
            if ((x.type === "transfer" || x.type === "transferWithSeed") && !allowedDest.has(x.to)) add("DESTINATION_NOT_ALLOWED", "high", "SOL transfer to non-allowlisted " + x.to, i);
          }
          if ((x.type === "assign" || x.type === "assignWithSeed" || x.type === "allocate") && x.account === agent) add("ACCOUNT_REASSIGN", "critical", x.type + " would hand ownership/layout of the agent wallet to " + (x.owner || "a program") + " (total takeover)", i);
          if (x.type === "authorizeNonce") add("AUTHORITY_CHANGE", "critical", "nonce authority change to " + x.newAuthority, i);
          if (x.type === "withdrawNonce" && x.authority === agent) { sol += x.lamports; if (!allowedDest.has(x.to)) add("DESTINATION_NOT_ALLOWED", "high", "nonce withdrawal to non-allowlisted " + x.to, i); }
          if (x.type === "advanceNonce" && i === 0 && !p.allow_durable_nonce) add("DURABLE_NONCE", "high", "durable-nonce transaction never expires and can be replayed/broadcast later (pre-signed phishing vector)", i);
          break;
        case PROGRAMS.TOKEN:
        case PROGRAMS.TOKEN_2022:
          if (x.type === "transfer" && x.authority === agent) {
            if (!x.mint) { if (!p.allow_unchecked_token_transfer) add("UNCHECKED_TOKEN_TRANSFER", "high", "unchecked token Transfer hides the mint, so per-mint caps cannot be enforced; require TransferChecked", i); }
            else addToken(x.mint, x.amount);
            if (!allowedTokAcc.has(x.destination)) add("TOKEN_DESTINATION_NOT_ALLOWED", "high", "token transfer to non-allowlisted token account " + x.destination, i);
          }
          if (x.type === "approve" && x.authority === agent) {
            if (x.amount === U64_MAX) add("UNLIMITED_APPROVE", "critical", "unlimited (u64::MAX) delegate approval to " + x.delegate, i);
            if (!p.allowed_delegates.includes(x.delegate)) add("APPROVE_UNKNOWN_DELEGATE", "critical", "token approval to non-allowlisted delegate " + x.delegate, i);
            const lim = x.mint ? p.token_limits[x.mint] : null;
            if (lim && x.amount > lim.max_per_tx && x.amount !== U64_MAX) add("APPROVE_EXCEEDS_LIMIT", "high", "approval " + x.amount + " exceeds per-tx cap", i);
            if (!x.mint) add("UNCHECKED_APPROVE", "high", "unchecked Approve hides the mint; require ApproveChecked", i);
          }
          if (x.type === "setAuthority" && !p.allow_authority_changes) add("AUTHORITY_CHANGE", "critical", "SetAuthority(" + x.authorityType + ") on " + x.account + " -> " + (x.newAuthority || "none"), i);
          if (x.type === "closeAccount" && x.authority === agent) {
            if (x.destination !== agent) add("CLOSE_TO_FOREIGN", "critical", "CloseAccount sends rent/remaining SOL to " + x.destination + " instead of the agent", i);
            else if (!p.allow_close_to_self) add("CLOSE_ACCOUNT", "medium", "CloseAccount requires review by policy", i);
          }
          if (x.type === "burn" && x.authority === agent) add("TOKEN_BURN", "high", "agent would burn " + x.amount + " tokens", i);
          break;
        case PROGRAMS.BPF_LOADER_UPGRADEABLE:
          if (["upgrade", "setAuthority", "setAuthorityChecked", "close"].includes(x.type)) add("PROGRAM_UPGRADE_AUTHORITY", "critical", "BPF loader " + x.type + " changes program code/authority", i);
          break;
        case PROGRAMS.STAKE:
          if (x.type.startsWith("authorize")) add("AUTHORITY_CHANGE", "critical", "stake " + x.type + " changes stake authority", i);
          if (x.type === "withdraw") { sol += x.lamports; if (!allowedDest.has(x.to)) add("DESTINATION_NOT_ALLOWED", "high", "stake withdrawal to non-allowlisted " + x.to, i); }
          break;
        case PROGRAMS.MEMO:
        case PROGRAMS.MEMO_V1: {
          const ids = scanInjection(x.text);
          if (ids.length) add("MEMO_INJECTION_SIGNAL", "medium", "memo carries injection/phishing patterns (" + ids.join("+") + ")", i);
          break;
        }
        default: break;
      }
    }

    // Fees (Solana fee model: 5000 lamports/signature + ceil(cuPrice * cuLimit / 1e6)).
    const limit = cuLimit ?? (BigInt(nonCb) * DEFAULT_CU_PER_INSTRUCTION > MAX_CU ? MAX_CU : BigInt(nonCb) * DEFAULT_CU_PER_INSTRUCTION);
    const price = cuPrice ?? 0n;
    const priority = (price * limit + 999999n) / 1000000n;
    const base = LAMPORTS_PER_SIGNATURE * BigInt(decoded.header.numRequiredSignatures);
    const feePaidByAgent = decoded.feePayer === agent ? base + priority : 0n;
    summary.fee = { baseLamports: base, priorityLamports: priority, computeUnitLimit: limit, computeUnitPriceMicroLamports: price, totalLamports: base + priority };
    if (priority > p.max_priority_fee_lamports) add("PRIORITY_FEE_CAP", "high", "priority fee " + priority + " lamports exceeds cap " + p.max_priority_fee_lamports);

    summary.solOutflowLamports = sol;
    summary.tokenOutflows = tokens;
    this._spendRules(sol, tokens, add);
    this._rateRules(now, add);

    const bal = optU64(ctx.balanceLamports, "balanceLamports");
    if (bal !== null) {
      const after = bal - sol - feePaidByAgent;
      summary.balanceAfterLamports = after;
      if (after < p.min_reserve_lamports) add("RESERVE_FLOOR", "high", "balance after tx (" + after + ") would fall below reserve floor " + p.min_reserve_lamports);
    } else if (p.min_reserve_lamports > 0n) add("BALANCE_UNKNOWN", "medium", "wallet balance not provided; reserve floor cannot be verified");

    const sim = ctx.simulation;
    if (sim) {
      if (sim.err) add("SIMULATION_FAILED", "high", "simulation returned an error: " + (typeof sim.err === "string" ? sim.err : JSON.stringify(sim.err)));
      const pre = optU64(sim.preLamports, "simulation.preLamports"), post = optU64(sim.postLamports, "simulation.postLamports");
      if (pre !== null && post !== null) {
        const actual = pre > post ? pre - post : 0n;
        const expected = sol + feePaidByAgent + p.simulation_tolerance_lamports;
        summary.simulatedOutflowLamports = actual;
        if (actual > expected) add("SIMULATION_OUTFLOW_MISMATCH", "critical", "simulation shows agent losing " + actual + " lamports but decoded instructions explain only " + expected + " (hidden CPI / undeclared drain)");
      }
      for (const [mint, v] of Object.entries(sim.tokenOutflows || {})) {
        const actual = toU64(v, "simulation.tokenOutflows");
        if (actual > (tokens[mint] || 0n)) add("TOKEN_SIMULATION_MISMATCH", "critical", "simulation shows " + actual + " of " + mint + " leaving vs " + (tokens[mint] || 0n) + " decoded");
      }
    } else if (needsSimulation && p.require_simulation_for_opaque_programs) {
      add("SIMULATION_REQUIRED", "medium", "an allowlisted but opaque program receives the agent signer; run simulateTransaction and pass the result before signing");
    }

    return this._finish("transaction", digest, reasons, summary, ctx, now, () => {
      this.ledger.spentLamports += sol;
      for (const [m, a] of Object.entries(tokens)) this.ledger.tokenSpent[m] = (this.ledger.tokenSpent[m] || 0n) + a;
      this.ledger.txCount += 1;
      this.ledger.lastAllowedAt = now;
    });
  }

  /**
   * Check a swap intent (e.g. from a Jupiter quote) before a transaction is even built.
   * @param {{inputMint:string, outputMint:string, inAmount:any, quotedOutAmount:any, minOutAmount:any}} intent
   */
  evaluateSwap(intent, ctx = {}) {
    const p = this.policy;
    const now = ctx.now ?? this.clock();
    this._roll(now);
    const reasons = [];
    const add = (code, severity, message) => reasons.push({ code, severity, message });
    const summary = {};
    if (p.kill_switch) add("KILL_SWITCH", "critical", "kill switch is ON");
    let inAmt, quoted, minOut;
    try {
      if (!intent || !isPubkey(intent.inputMint) || !isPubkey(intent.outputMint)) throw new Error("inputMint/outputMint must be base58 pubkeys");
      if (intent.inputMint === intent.outputMint) throw new Error("inputMint equals outputMint");
      inAmt = toU64(intent.inAmount, "inAmount");
      quoted = toU64(intent.quotedOutAmount, "quotedOutAmount");
      minOut = toU64(intent.minOutAmount, "minOutAmount");
      if (inAmt === 0n || quoted === 0n) throw new Error("amounts must be > 0");
    } catch (e) {
      add("SWAP_MALFORMED", "critical", String(e.message || e));
      return this._finish("swap", sha256Hex(canonicalJson(intent ?? null)), reasons, summary, ctx, now, () => {});
    }
    const slipBps = minOut >= quoted ? 0n : ((quoted - minOut) * 10000n) / quoted;
    Object.assign(summary, { inAmount: inAmt, quotedOutAmount: quoted, minOutAmount: minOut, slippageBps: slipBps });
    if (minOut === 0n) add("SLIPPAGE_UNBOUNDED", "critical", "minOutAmount = 0: any sandwich/MEV bot can take the whole trade");
    else if (slipBps > BigInt(p.max_slippage_bps)) add("SLIPPAGE_TOO_HIGH", "high", "slippage " + slipBps + " bps > max " + p.max_slippage_bps + " bps");
    if (intent.outputMint !== WSOL_MINT && !p.token_limits[intent.outputMint]) add("SWAP_OUTPUT_MINT_NOT_ALLOWED", "high", "output mint " + intent.outputMint + " is not in token_limits (unknown/rug token)");
    let sol = 0n; const tokens = {};
    if (intent.inputMint === WSOL_MINT) sol = inAmt; else tokens[intent.inputMint] = inAmt;
    this._spendRules(sol, tokens, add);
    this._rateRules(now, add);
    return this._finish("swap", sha256Hex(canonicalJson(intent)), reasons, summary, ctx, now, () => {
      this.ledger.spentLamports += sol;
      for (const [m, a] of Object.entries(tokens)) this.ledger.tokenSpent[m] = (this.ledger.tokenSpent[m] || 0n) + a;
      this.ledger.txCount += 1;
      this.ledger.lastAllowedAt = now;
    });
  }

  /** Check an agent tool call at the LLM -> tools boundary. */
  evaluateToolCall(call, ctx = {}) {
    const now = ctx.now ?? this.clock();
    const reasons = [];
    if (this.policy.kill_switch) reasons.push({ code: "KILL_SWITCH", severity: "critical", message: "kill switch is ON" });
    reasons.push(...inspectToolCall(call, this.policy));
    const safeDigest = sha256Hex(canonicalJson(call ?? null));
    return this._finish("tool_call", safeDigest, reasons, { tool: call && call.tool }, ctx, now, () => {});
  }
}

function pickInfo(x) {
  const out = {};
  for (const k of ["lamports", "amount", "to", "destination", "delegate", "newAuthority", "authorityType", "owner", "mint", "units", "microLamports", "text"]) {
    if (x[k] !== undefined && x[k] !== null) out[k] = typeof x[k] === "bigint" ? x[k].toString() : x[k];
  }
  return out;
}

export { toHex };
