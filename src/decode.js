// Instruction decoders for programs that can move value or change control of accounts.
import { b58encode } from "./base58.js";
import { readU32LE, readU64LE, U64_MAX } from "./bytes.js";
import { PROGRAMS, PROGRAM_NAMES } from "./programs.js";

const pk = (data, off) => {
  if (off + 32 > data.length) throw new Error("read past end of instruction data (pubkey)");
  return b58encode(data.subarray(off, off + 32));
};
const acc = (ix, i) => (ix.accounts[i] ? ix.accounts[i].pubkey : null);
const needAccounts = (ix, n, what) => {
  if (ix.accounts.length < n) throw new Error(what + " expects at least " + n + " accounts, got " + ix.accounts.length);
};

const TOKEN_AUTHORITY_TYPES = ["MintTokens", "FreezeAccount", "AccountOwner", "CloseAccount"];

function decodeSystem(ix) {
  const d = ix.data;
  const tag = readU32LE(d, 0);
  switch (tag) {
    case 0: needAccounts(ix, 2, "CreateAccount");
      return { type: "createAccount", lamports: readU64LE(d, 4), space: readU64LE(d, 12), owner: pk(d, 20), from: acc(ix, 0), to: acc(ix, 1) };
    case 1: needAccounts(ix, 1, "Assign");
      return { type: "assign", account: acc(ix, 0), owner: pk(d, 4) };
    case 2: needAccounts(ix, 2, "Transfer");
      if (d.length !== 12) throw new Error("Transfer data must be 12 bytes");
      return { type: "transfer", lamports: readU64LE(d, 4), from: acc(ix, 0), to: acc(ix, 1) };
    case 3: {
      needAccounts(ix, 2, "CreateAccountWithSeed");
      const seedLen = Number(readU64LE(d, 36));
      if (seedLen > 32) throw new Error("seed too long");
      const o = 44 + seedLen;
      return { type: "createAccountWithSeed", lamports: readU64LE(d, o), space: readU64LE(d, o + 8), owner: pk(d, o + 16), from: acc(ix, 0), to: acc(ix, 1) };
    }
    case 4: needAccounts(ix, 3, "AdvanceNonceAccount");
      return { type: "advanceNonce", nonceAccount: acc(ix, 0), authority: acc(ix, 2) };
    case 5: needAccounts(ix, 5, "WithdrawNonceAccount");
      return { type: "withdrawNonce", lamports: readU64LE(d, 4), nonceAccount: acc(ix, 0), to: acc(ix, 1), authority: acc(ix, 4) };
    case 6: return { type: "initializeNonce", nonceAccount: acc(ix, 0), authority: pk(d, 4) };
    case 7: needAccounts(ix, 2, "AuthorizeNonceAccount");
      return { type: "authorizeNonce", nonceAccount: acc(ix, 0), authority: acc(ix, 1), newAuthority: pk(d, 4) };
    case 8: return { type: "allocate", account: acc(ix, 0), space: readU64LE(d, 4) };
    case 9: return { type: "allocateWithSeed", account: acc(ix, 0) };
    case 10: {
      needAccounts(ix, 2, "AssignWithSeed");
      const seedLen = Number(readU64LE(d, 36));
      if (seedLen > 32) throw new Error("seed too long");
      return { type: "assignWithSeed", account: acc(ix, 0), base: acc(ix, 1), owner: pk(d, 44 + seedLen) };
    }
    case 11: needAccounts(ix, 3, "TransferWithSeed");
      return { type: "transferWithSeed", lamports: readU64LE(d, 4), from: acc(ix, 0), base: acc(ix, 1), to: acc(ix, 2) };
    case 12: return { type: "upgradeNonce", nonceAccount: acc(ix, 0) };
    default: throw new Error("unknown System instruction tag " + tag);
  }
}

function decodeToken(ix) {
  const d = ix.data;
  if (d.length < 1) throw new Error("empty token instruction");
  const tag = d[0];
  switch (tag) {
    case 3: needAccounts(ix, 3, "Transfer");
      return { type: "transfer", amount: readU64LE(d, 1), source: acc(ix, 0), destination: acc(ix, 1), authority: acc(ix, 2), mint: null };
    case 4: needAccounts(ix, 3, "Approve");
      return { type: "approve", amount: readU64LE(d, 1), source: acc(ix, 0), delegate: acc(ix, 1), authority: acc(ix, 2), mint: null };
    case 5: needAccounts(ix, 2, "Revoke");
      return { type: "revoke", source: acc(ix, 0), authority: acc(ix, 1) };
    case 6: {
      needAccounts(ix, 2, "SetAuthority");
      if (d.length < 3) throw new Error("SetAuthority data too short");
      const at = d[1];
      const hasNew = d[2] === 1;
      if (d[2] > 1) throw new Error("invalid COption tag");
      return { type: "setAuthority", authorityType: TOKEN_AUTHORITY_TYPES[at] || ("Unknown(" + at + ")"), newAuthority: hasNew ? pk(d, 3) : null, account: acc(ix, 0), authority: acc(ix, 1) };
    }
    case 7: return { type: "mintTo", amount: readU64LE(d, 1), mint: acc(ix, 0), destination: acc(ix, 1), authority: acc(ix, 2) };
    case 8: needAccounts(ix, 3, "Burn");
      return { type: "burn", amount: readU64LE(d, 1), account: acc(ix, 0), mint: acc(ix, 1), authority: acc(ix, 2) };
    case 9: needAccounts(ix, 3, "CloseAccount");
      return { type: "closeAccount", account: acc(ix, 0), destination: acc(ix, 1), authority: acc(ix, 2) };
    case 10: return { type: "freezeAccount", account: acc(ix, 0) };
    case 11: return { type: "thawAccount", account: acc(ix, 0) };
    case 12: needAccounts(ix, 4, "TransferChecked");
      return { type: "transfer", checked: true, amount: readU64LE(d, 1), decimals: d[9], source: acc(ix, 0), mint: acc(ix, 1), destination: acc(ix, 2), authority: acc(ix, 3) };
    case 13: needAccounts(ix, 4, "ApproveChecked");
      return { type: "approve", checked: true, amount: readU64LE(d, 1), decimals: d[9], source: acc(ix, 0), mint: acc(ix, 1), delegate: acc(ix, 2), authority: acc(ix, 3) };
    case 14: return { type: "mintTo", checked: true, amount: readU64LE(d, 1), mint: acc(ix, 0), destination: acc(ix, 1), authority: acc(ix, 2) };
    case 15: needAccounts(ix, 3, "BurnChecked");
      return { type: "burn", checked: true, amount: readU64LE(d, 1), account: acc(ix, 0), mint: acc(ix, 1), authority: acc(ix, 2) };
    case 1: case 16: case 18: return { type: "initializeAccount", account: acc(ix, 0), mint: acc(ix, 1) };
    case 17: return { type: "syncNative", account: acc(ix, 0) };
    default: throw new Error("token instruction tag " + tag + " is not decoded by this guardrail");
  }
}

function decodeComputeBudget(ix) {
  const d = ix.data;
  if (d.length < 1) throw new Error("empty compute budget instruction");
  switch (d[0]) {
    case 1: return { type: "requestHeapFrame", bytes: readU32LE(d, 1) };
    case 2: return { type: "setComputeUnitLimit", units: readU32LE(d, 1) };
    case 3: return { type: "setComputeUnitPrice", microLamports: readU64LE(d, 1) };
    case 4: return { type: "setLoadedAccountsDataSizeLimit", bytes: readU32LE(d, 1) };
    default: throw new Error("unknown ComputeBudget tag " + d[0]);
  }
}

function decodeLoader(ix) {
  const tag = readU32LE(ix.data, 0);
  const names = { 0: "initializeBuffer", 1: "write", 2: "deployWithMaxDataLen", 3: "upgrade", 4: "setAuthority", 5: "close", 6: "extendProgram", 7: "setAuthorityChecked" };
  if (!(tag in names)) throw new Error("unknown BPF loader tag " + tag);
  return { type: names[tag] };
}

function decodeStake(ix) {
  const tag = readU32LE(ix.data, 0);
  const names = { 0: "initialize", 1: "authorize", 2: "delegateStake", 3: "split", 4: "withdraw", 5: "deactivate", 6: "setLockup", 7: "merge", 8: "authorizeWithSeed", 9: "initializeChecked", 10: "authorizeChecked", 11: "authorizeCheckedWithSeed", 12: "setLockupChecked" };
  if (!(tag in names)) throw new Error("unknown Stake tag " + tag);
  const out = { type: names[tag] };
  if (tag === 4) { out.lamports = readU64LE(ix.data, 4); out.to = acc(ix, 1); }
  return out;
}

function decodeMemo(ix) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(ix.data);
  return { type: "memo", text };
}

const DECODERS = {
  [PROGRAMS.SYSTEM]: decodeSystem,
  [PROGRAMS.TOKEN]: decodeToken,
  [PROGRAMS.TOKEN_2022]: decodeToken,
  [PROGRAMS.COMPUTE_BUDGET]: decodeComputeBudget,
  [PROGRAMS.BPF_LOADER_UPGRADEABLE]: decodeLoader,
  [PROGRAMS.STAKE]: decodeStake,
  [PROGRAMS.MEMO]: decodeMemo,
  [PROGRAMS.MEMO_V1]: decodeMemo,
};

/** Decode one instruction. Returns {program, programName, decoded|null, error|null}. Never throws. */
export function decodeInstruction(ix) {
  const programName = PROGRAM_NAMES[ix.programId] || null;
  const fn = DECODERS[ix.programId];
  if (!fn) return { program: ix.programId, programName, decoded: null, error: null, opaque: true };
  try {
    return { program: ix.programId, programName, decoded: fn(ix), error: null, opaque: false };
  } catch (e) {
    return { program: ix.programId, programName, decoded: null, error: String(e.message || e), opaque: false };
  }
}

export { U64_MAX };
