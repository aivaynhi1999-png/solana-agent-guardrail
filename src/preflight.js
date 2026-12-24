// Preflight devnet simulator: compare account state BEFORE a transaction with the
// post-state returned by a read-only simulateTransaction. The older --simulate hook
// only compared the fee payer's lamports. Token amount, token owner, delegate and
// close authority are decoded here from raw account bytes. Never signs, never sends.
import { decodeTransaction } from "./tx.js";
import { b58encode } from "./base58.js";
import { PROGRAMS } from "./programs.js";

const TOKEN_ACCOUNT_LEN = 165;
const U64_MAX = (1n << 64n) - 1n;

function readU64LE(data, offset) {
  let n = 0n;
  for (let i = 7; i >= 0; i--) n = (n << 8n) | BigInt(data[offset + i]);
  return n;
}
function readU32LE(data, offset) {
  return (data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24)) >>> 0;
}

/** SPL Token / Token-2022 account base layout (165 bytes). Extensions, if any, follow. */
export function parseTokenAccount(data, ownerProgram) {
  if (!(data instanceof Uint8Array) || data.length < TOKEN_ACCOUNT_LEN) return null;
  if (ownerProgram !== PROGRAMS.TOKEN && ownerProgram !== PROGRAMS.TOKEN_2022) return null;
  const delegateTag = readU32LE(data, 72);
  const closeTag = readU32LE(data, 129);
  if (delegateTag !== 0 && delegateTag !== 1) return null;
  if (closeTag !== 0 && closeTag !== 1) return null;
  return {
    mint: b58encode(data.subarray(0, 32)),
    owner: b58encode(data.subarray(32, 64)),
    amount: readU64LE(data, 64),
    delegate: delegateTag === 1 ? b58encode(data.subarray(76, 108)) : null,
    state: data[108],
    delegatedAmount: readU64LE(data, 121),
    closeAuthority: closeTag === 1 ? b58encode(data.subarray(133, 165)) : null,
  };
}

export function snapshotAccount(pubkey, acct) {
  if (!acct) return { pubkey, exists: false, lamports: 0n, ownerProgram: null, token: null };
  const data = acct.data instanceof Uint8Array ? acct.data : new Uint8Array();
  return {
    pubkey,
    exists: true,
    lamports: BigInt(acct.lamports),
    ownerProgram: acct.owner || null,
    token: parseTokenAccount(data, acct.owner),
  };
}

function short(pk) {
  if (!pk) return "none";
  return pk.length > 12 ? pk.slice(0, 6) + "..." + pk.slice(-4) : pk;
}

function pushRow(rows, pubkey, field, before, after) {
  const b = before === null || before === undefined ? "none" : String(before);
  const a = after === null || after === undefined ? "none" : String(after);
  rows.push({ account: pubkey, field, before: b, after: a, changed: b !== a });
}

/** Before/after rows plus diff findings for accounts the agent controls. */
export function diffSnapshots(addresses, beforeList, afterList, agent) {
  const rows = [];
  const findings = [];
  const add = (code, severity, message, account) => findings.push({ code, severity, message, account });

  addresses.forEach((pubkey, i) => {
    const before = snapshotAccount(pubkey, beforeList[i]);
    const afterKnown = afterList !== null && afterList !== undefined;
    const after = afterKnown ? snapshotAccount(pubkey, afterList[i]) : null;

    pushRow(rows, pubkey, "lamports", before.exists ? before.lamports : "missing", afterKnown ? (after.exists ? after.lamports : "missing") : "unavailable");
    pushRow(rows, pubkey, "program owner", before.ownerProgram, afterKnown ? after.ownerProgram : "unavailable");

    const watchedToken = !!(before.token && (before.token.owner === agent || pubkey === agent));
    if (before.token || (after && after.token)) {
      const bt = before.token;
      const at = afterKnown ? after.token : null;
      pushRow(rows, pubkey, "token amount", bt ? bt.amount : "none", afterKnown ? (at ? at.amount : "none") : "unavailable");
      pushRow(rows, pubkey, "token owner", bt ? bt.owner : "none", afterKnown ? (at ? at.owner : "none") : "unavailable");
      pushRow(rows, pubkey, "delegate", bt ? bt.delegate : "none", afterKnown ? (at ? at.delegate : "none") : "unavailable");
      pushRow(rows, pubkey, "delegated amount", bt ? bt.delegatedAmount : "none", afterKnown ? (at ? at.delegatedAmount : "none") : "unavailable");
      pushRow(rows, pubkey, "close authority", bt ? bt.closeAuthority : "none", afterKnown ? (at ? at.closeAuthority : "none") : "unavailable");
    }

    if (!afterKnown) return;

    if (pubkey === agent && before.exists && before.ownerProgram && after.exists && after.ownerProgram && before.ownerProgram !== after.ownerProgram) {
      add("PROGRAM_OWNER_CHANGED", "critical", "agent account program owner " + short(before.ownerProgram) + " -> " + short(after.ownerProgram), pubkey);
    }
    if (pubkey === agent && before.exists && !after.exists) {
      add("AGENT_ACCOUNT_CLOSED", "critical", "agent account is closed in the simulated post-state", pubkey);
    }

    if (!watchedToken) return;
    const bt = before.token;
    if (!after.exists || !after.token) {
      add("TOKEN_ACCOUNT_CLOSED", "critical", "token account owned by the agent is closed or no longer a token account after simulation", pubkey);
      return;
    }
    const at = after.token;
    if (bt.owner !== at.owner) {
      add("TOKEN_OWNER_CHANGED", "critical", "token owner " + short(bt.owner) + " -> " + short(at.owner) + " (ownership takeover)", pubkey);
    }
    if ((bt.delegate || null) !== (at.delegate || null)) {
      const unlimited = at.delegatedAmount === U64_MAX ? " (unlimited u64::MAX)" : "";
      add("TOKEN_DELEGATE_CHANGED", "critical", "delegate " + short(bt.delegate) + " -> " + short(at.delegate) + ", delegated amount " + at.delegatedAmount.toString() + unlimited, pubkey);
    } else if (at.delegate && at.delegatedAmount > bt.delegatedAmount) {
      add("TOKEN_DELEGATE_CHANGED", "critical", "delegated amount increased " + bt.delegatedAmount.toString() + " -> " + at.delegatedAmount.toString() + " for delegate " + short(at.delegate), pubkey);
    }
    if ((bt.closeAuthority || null) !== (at.closeAuthority || null)) {
      add("CLOSE_AUTHORITY_CHANGED", "critical", "close authority " + short(bt.closeAuthority) + " -> " + short(at.closeAuthority), pubkey);
    }
  });

  return { rows, findings };
}

export function watchedAddresses(decoded, agent) {
  const out = [];
  const seen = new Set();
  const add = (pk) => {
    if (!pk || seen.has(pk) || String(pk).startsWith("LOOKUP:")) return;
    seen.add(pk);
    out.push(pk);
  };
  add(agent);
  add(decoded.feePayer);
  const nStatic = decoded.staticKeys.length;
  decoded.accountKeys.forEach((pk, i) => {
    const signer = i < decoded.header.numRequiredSignatures;
    let writable;
    if (i < nStatic) {
      writable = signer
        ? i < decoded.header.numRequiredSignatures - decoded.header.numReadonlySigned
        : i < nStatic - decoded.header.numReadonlyUnsigned;
    } else {
      writable = decoded.instructions.some((ix) => ix.accounts.some((a) => a.pubkey === pk && a.isWritable));
    }
    if (writable || signer) add(pk);
  });
  for (const ix of decoded.instructions) {
    for (const a of ix.accounts) if (a.isWritable) add(a.pubkey);
  }
  return out.slice(0, 20);
}

export function combineVerdict(engineVerdict, findings, simulationErr) {
  if (simulationErr) return "DENY";
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "DENY";
  return engineVerdict;
}

export function displayVerdict(verdict) {
  if (verdict === "ALLOW") return "ALLOW";
  if (verdict === "REVIEW") return "REVIEW";
  return "BLOCK";
}

/** Run the read-only preflight. rpc must be a ReadOnlyRpc. */
export async function runPreflight(rpc, guard, base64Tx) {
  const agent = guard.policy.agent_wallet;
  let decoded = decodeTransaction(base64Tx);
  let resolvedLookups = null;
  if (decoded.lookups.length) {
    resolvedLookups = await rpc.resolveLookupTables(decoded.lookups.map((l) => l.table));
    decoded = decodeTransaction(base64Tx, { resolvedLookups });
  }
  const addresses = watchedAddresses(decoded, agent);
  const latestBlockhash = await rpc.getLatestBlockhash();
  const slotNow = await rpc.getSlot();
  const pre = await rpc.getMultipleAccounts(addresses);
  const sim = await rpc.simulateAccounts(base64Tx, addresses);

  const engineCtx = { commit: false };
  if (resolvedLookups) engineCtx.resolvedLookups = resolvedLookups;
  const walletIndex = addresses.indexOf(agent);
  const preWallet = walletIndex >= 0 ? pre.accounts[walletIndex] : null;
  if (preWallet) engineCtx.balanceLamports = preWallet.lamports;
  const postWallet = sim.accounts && walletIndex >= 0 ? sim.accounts[walletIndex] : null;
  engineCtx.simulation = {
    err: sim.err,
    preLamports: preWallet ? preWallet.lamports : 0n,
    postLamports: postWallet ? postWallet.lamports : (sim.err ? (preWallet ? preWallet.lamports : 0n) : 0n),
    logs: sim.logs,
    unitsConsumed: sim.unitsConsumed,
    slot: sim.slot,
  };

  const decision = guard.evaluateTransaction(base64Tx, engineCtx);
  const diff = diffSnapshots(addresses, pre.accounts, sim.err ? null : sim.accounts, agent);
  if (sim.err) {
    diff.findings.push({
      code: "SIMULATION_FAILED",
      severity: "high",
      message: "devnet simulation returned an error: " + (typeof sim.err === "string" ? sim.err : JSON.stringify(sim.err)),
      account: agent,
    });
  }
  if (decoded.unresolvedLookups.length) {
    diff.findings.push({
      code: "LOOKUP_UNRESOLVED",
      severity: "high",
      message: "address lookup table not resolved: " + decoded.unresolvedLookups.join(", "),
      account: null,
    });
  }

  const verdict = combineVerdict(decision.verdict, diff.findings, sim.err);
  return {
    mode: "READ_ONLY_NO_SIGNATURE",
    clusterRpc: rpc.url,
    slot: sim.slot || pre.slot || slotNow,
    slotBefore: pre.slot || slotNow,
    latestBlockhash,
    txRecentBlockhash: decoded.recentBlockhash,
    replaceRecentBlockhash: true,
    sigVerify: false,
    agent,
    watched: addresses,
    engineVerdict: decision.verdict,
    engineReasons: decision.reasons.map((r) => ({ code: r.code, severity: r.severity, message: r.message, instruction: r.instruction })),
    diffFindings: diff.findings,
    rows: diff.rows,
    simulationErr: sim.err,
    unitsConsumed: sim.unitsConsumed,
    verdict,
    display: displayVerdict(verdict),
    logs: sim.logs,
  };
}

function pad(s, n) {
  s = String(s);
  return s.length >= n ? s.slice(0, n - 1) + " " : s + " ".repeat(n - s.length);
}
function clip(s) {
  s = String(s);
  return s.length > 46 ? s.slice(0, 18) + "..." + s.slice(-18) : s;
}

export function formatPreflight(report) {
  const lines = [];
  lines.push("PREFLIGHT DEVNET SIMULATOR  (read-only, sigVerify=false, nothing signed or sent)");
  lines.push("rpc: " + report.clusterRpc);
  lines.push("slot: " + report.slot + "    latest blockhash: " + report.latestBlockhash);
  lines.push("tx recent blockhash: " + report.txRecentBlockhash + "    replaceRecentBlockhash: true");
  lines.push("agent: " + report.agent);
  lines.push("");
  lines.push(pad("ACCOUNT", 18) + pad("FIELD", 20) + pad("BEFORE", 46) + pad("AFTER", 46) + "CHANGE");
  for (const row of report.rows) {
    lines.push(
      pad(short(row.account), 18) +
      pad(row.field, 20) +
      pad(clip(row.before), 46) +
      pad(clip(row.after), 46) +
      (row.changed ? "CHANGED" : "same")
    );
  }
  lines.push("");
  lines.push("engine verdict: " + report.engineVerdict + (report.engineReasons.length ? "  (" + report.engineReasons.map((r) => r.code).join(", ") + ")" : ""));
  for (const r of report.engineReasons) lines.push("  - [" + r.severity + "] " + r.code + ": " + r.message);
  const diffLabel = report.diffFindings.length ? "BLOCK" : "clean";
  lines.push("preflight diff: " + diffLabel);
  for (const f of report.diffFindings) lines.push("  - [" + f.severity + "] " + f.code + ": " + f.message);
  lines.push("final: " + report.display);
  return lines.join("\n");
}
