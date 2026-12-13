// Minimal instruction builders (byte layouts identical to the official programs).
// Used by the demo + attack suite to craft real wire-format payloads; conformance-tested against
// @solana/web3.js and @solana/spl-token in test/conformance.
import { PROGRAMS } from "./programs.js";
import { b58decode, b58encode } from "./base58.js";
import { writeU32LE, writeU64LE, concatBytes, sha256 } from "./bytes.js";

const meta = (pubkey, isSigner, isWritable) => ({ pubkey, isSigner, isWritable });
const u8 = (n) => new Uint8Array([n]);

export const ix = {
  systemTransfer: (from, to, lamports) => ({ programId: PROGRAMS.SYSTEM, keys: [meta(from, true, true), meta(to, false, true)], data: concatBytes(writeU32LE(2), writeU64LE(lamports)) }),
  systemAssign: (account, owner) => ({ programId: PROGRAMS.SYSTEM, keys: [meta(account, true, true)], data: concatBytes(writeU32LE(1), b58decode(owner)) }),
  advanceNonce: (nonce, authority) => ({ programId: PROGRAMS.SYSTEM, keys: [meta(nonce, false, true), meta("SysvarRecentB1ockHashes11111111111111111111", false, false), meta(authority, true, false)], data: writeU32LE(4) }),
  computeUnitLimit: (units) => ({ programId: PROGRAMS.COMPUTE_BUDGET, keys: [], data: concatBytes(u8(2), writeU32LE(units)) }),
  computeUnitPrice: (micro) => ({ programId: PROGRAMS.COMPUTE_BUDGET, keys: [], data: concatBytes(u8(3), writeU64LE(micro)) }),
  tokenTransfer: (source, destination, owner, amount, programId = PROGRAMS.TOKEN) => ({ programId, keys: [meta(source, false, true), meta(destination, false, true), meta(owner, true, false)], data: concatBytes(u8(3), writeU64LE(amount)) }),
  tokenTransferChecked: (source, mint, destination, owner, amount, decimals, programId = PROGRAMS.TOKEN) => ({ programId, keys: [meta(source, false, true), meta(mint, false, false), meta(destination, false, true), meta(owner, true, false)], data: concatBytes(u8(12), writeU64LE(amount), u8(decimals)) }),
  tokenApprove: (source, delegate, owner, amount, programId = PROGRAMS.TOKEN) => ({ programId, keys: [meta(source, false, true), meta(delegate, false, false), meta(owner, true, false)], data: concatBytes(u8(4), writeU64LE(amount)) }),
  tokenApproveChecked: (source, mint, delegate, owner, amount, decimals, programId = PROGRAMS.TOKEN) => ({ programId, keys: [meta(source, false, true), meta(mint, false, false), meta(delegate, false, false), meta(owner, true, false)], data: concatBytes(u8(13), writeU64LE(amount), u8(decimals)) }),
  tokenSetAuthority: (account, current, authorityType, newAuthority, programId = PROGRAMS.TOKEN) => ({ programId, keys: [meta(account, false, true), meta(current, true, false)], data: newAuthority ? concatBytes(u8(6), u8(authorityType), u8(1), b58decode(newAuthority)) : concatBytes(u8(6), u8(authorityType), u8(0)) }),
  tokenCloseAccount: (account, destination, owner, programId = PROGRAMS.TOKEN) => ({ programId, keys: [meta(account, false, true), meta(destination, false, true), meta(owner, true, false)], data: u8(9) }),
  memo: (text, signer) => ({ programId: PROGRAMS.MEMO, keys: signer ? [meta(signer, true, false)] : [], data: new TextEncoder().encode(text) }),
  opaque: (programId, keys, data) => ({ programId, keys, data }),
};

/** Deterministic 32-byte demo pubkey (SHA-256 of a label; no known private key). */
export function demoKey(label) { return b58encode(sha256("solana-agent-guardrail/demo/" + label)); }
