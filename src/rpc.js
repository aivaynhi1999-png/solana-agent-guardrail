// Read-only Solana JSON-RPC adapter. Only allowlisted read methods can be called; anything that could
// change state (sendTransaction, requestAirdrop, ...) is refused BEFORE any network I/O.
import { isPubkey, b58encode } from "./base58.js";
import { fromBase64 } from "./bytes.js";

export const CLUSTERS = {
  devnet: "https://api.devnet.solana.com",
  testnet: "https://api.testnet.solana.com",
  "mainnet-beta": "https://api.mainnet-beta.solana.com",
};

export const READ_ONLY_METHODS = new Set([
  "getHealth", "getVersion", "getSlot", "getBalance", "getAccountInfo", "getMultipleAccounts",
  "getLatestBlockhash", "getRecentPrioritizationFees", "getSignaturesForAddress", "getTransaction",
  "getMinimumBalanceForRentExemption", "simulateTransaction",
]);

export class RpcError extends Error {
  constructor(message, code) { super(message); this.name = "RpcError"; this.code = code; }
}

export class ReadOnlyRpc {
  /** @param {string} url @param {{fetch?: typeof fetch, timeoutMs?: number, retries?: number}} [opts] */
  constructor(url, opts = {}) {
    this.url = CLUSTERS[url] || url;
    if (!/^https?:\/\//.test(this.url)) throw new RpcError("RPC url must be http(s) or a cluster name");
    this.fetch = opts.fetch || globalThis.fetch;
    this.timeoutMs = opts.timeoutMs ?? 15000;
    this.retries = opts.retries ?? 2;
    this.id = 0;
  }

  async call(method, params = []) {
    if (!READ_ONLY_METHODS.has(method)) throw new RpcError("method '" + method + "' is not allowed: guardrail RPC is read-only", "READ_ONLY");
    if (method === "simulateTransaction") {
      const cfg = params[1] || {};
      if (cfg.sigVerify === true) throw new RpcError("simulateTransaction must run with sigVerify:false (no keys here)", "READ_ONLY");
    }
    let lastErr;
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      try {
        const ctl = typeof AbortController !== "undefined" ? new AbortController() : null;
        const t = ctl ? setTimeout(() => ctl.abort(), this.timeoutMs) : null;
        const res = await this.fetch(this.url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params }),
          signal: ctl ? ctl.signal : undefined,
        });
        if (t) clearTimeout(t);
        if (res.status === 429 || res.status >= 500) throw new RpcError("HTTP " + res.status, "HTTP");
        const body = await res.json();
        if (body.error) throw new RpcError(method + ": " + (body.error.message || JSON.stringify(body.error)), "RPC");
        return body.result;
      } catch (e) {
        lastErr = e;
        if (e instanceof RpcError && e.code === "RPC") throw e;
        if (attempt < this.retries) await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
      }
    }
    throw lastErr;
  }

  async getBalance(pubkey) {
    if (!isPubkey(pubkey)) throw new RpcError("invalid pubkey");
    const r = await this.call("getBalance", [pubkey, { commitment: "confirmed" }]);
    return BigInt(r.value);
  }

  async getLatestBlockhash() {
    const r = await this.call("getLatestBlockhash", [{ commitment: "confirmed" }]);
    return r.value.blockhash;
  }

  /** Read-only simulation hook. Returns the shape Guardrail.evaluateTransaction expects in ctx.simulation. */
  async simulate(base64Tx, wallet) {
    const pre = await this.getBalance(wallet);
    const r = await this.call("simulateTransaction", [base64Tx, {
      encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed",
      accounts: { encoding: "base64", addresses: [wallet] },
    }]);
    const v = r.value;
    const acct = v.accounts && v.accounts[0];
    return {
      err: v.err || null,
      preLamports: pre,
      postLamports: acct ? BigInt(acct.lamports) : (v.err ? pre : 0n),
      logs: v.logs || [],
      unitsConsumed: v.unitsConsumed ?? null,
      slot: r.context && r.context.slot,
    };
  }

  /** Resolve address lookup tables (on-chain layout: 56-byte meta header, then 32-byte addresses). */
  async resolveLookupTables(tables) {
    const out = {};
    for (const t of tables) {
      const r = await this.call("getAccountInfo", [t, { encoding: "base64", commitment: "confirmed" }]);
      if (!r.value) throw new RpcError("lookup table " + t + " not found");
      const data = fromBase64(r.value.data[0]);
      if (data.length < 56 || (data.length - 56) % 32 !== 0) throw new RpcError("account " + t + " is not a lookup table");
      const addrs = [];
      for (let o = 56; o < data.length; o += 32) addrs.push(b58encode(data.subarray(o, o + 32)));
      out[t] = addrs;
    }
    return out;
  }

  async getSlot() {
    return await this.call("getSlot", [{ commitment: "confirmed" }]);
  }

  /** Pre-state for the preflight diff. Read-only getMultipleAccounts, base64 data. */
  async getMultipleAccounts(pubkeys) {
    if (!Array.isArray(pubkeys) || pubkeys.length === 0) return { slot: null, accounts: [] };
    if (pubkeys.length > 100) throw new RpcError("getMultipleAccounts supports at most 100 addresses");
    for (const k of pubkeys) if (!isPubkey(k)) throw new RpcError("invalid pubkey");
    const r = await this.call("getMultipleAccounts", [pubkeys, { encoding: "base64", commitment: "confirmed" }]);
    return {
      slot: r.context && r.context.slot,
      accounts: (r.value || []).map((acct) => acct ? {
        lamports: BigInt(acct.lamports),
        owner: acct.owner,
        data: acct.data && acct.data[0] ? fromBase64(acct.data[0]) : new Uint8Array(),
        executable: !!acct.executable,
      } : null),
    };
  }

  /**
   * Read-only simulation that returns the post-state of the requested accounts.
   * sigVerify is always false: this process never holds keys and never sends.
   */
  async simulateAccounts(base64Tx, addresses) {
    if (!Array.isArray(addresses) || addresses.length === 0) throw new RpcError("simulateAccounts needs at least one address");
    if (addresses.length > 20) throw new RpcError("simulateAccounts watches at most 20 addresses");
    for (const k of addresses) if (!isPubkey(k)) throw new RpcError("invalid pubkey");
    const r = await this.call("simulateTransaction", [base64Tx, {
      encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed",
      accounts: { encoding: "base64", addresses },
    }]);
    const v = r.value || {};
    const accounts = Array.isArray(v.accounts) ? v.accounts.map((acct) => acct ? {
      lamports: BigInt(acct.lamports),
      owner: acct.owner,
      data: acct.data && acct.data[0] ? fromBase64(acct.data[0]) : new Uint8Array(),
      executable: !!acct.executable,
    } : null) : null;
    return {
      err: v.err || null,
      logs: v.logs || [],
      unitsConsumed: v.unitsConsumed ?? null,
      slot: r.context && r.context.slot,
      accounts,
    };
  }
}
