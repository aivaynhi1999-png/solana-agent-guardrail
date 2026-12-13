// Solana wire-format transaction codec (legacy + v0), strict and fail-closed.
// Decodes exactly what a wallet would be asked to sign; never trusts agent-supplied summaries.
import { b58encode, b58decode, isPubkey } from "./base58.js";
import { fromBase64, toBase64, concatBytes } from "./bytes.js";

export const PACKET_DATA_SIZE = 1232;

export class TxDecodeError extends Error {
  constructor(message) { super(message); this.name = "TxDecodeError"; }
}

class Reader {
  constructor(bytes) { this.b = bytes; this.o = 0; }
  need(n, what) {
    if (!Number.isInteger(n) || n < 0 || this.o + n > this.b.length) throw new TxDecodeError("truncated transaction while reading " + what);
  }
  u8(what) { this.need(1, what); return this.b[this.o++]; }
  bytes(n, what) { this.need(n, what); const s = this.b.subarray(this.o, this.o + n); this.o += n; return s; }
  shortvec(what) {
    let len = 0;
    for (let i = 0; i < 3; i++) {
      const byte = this.u8(what);
      len |= (byte & 0x7f) << (7 * i);
      if ((byte & 0x80) === 0) {
        if (i > 0 && byte === 0) throw new TxDecodeError("non-canonical compact-u16 for " + what);
        return len;
      }
      if (i === 2) throw new TxDecodeError("compact-u16 overflow for " + what);
    }
    throw new TxDecodeError("compact-u16 overflow for " + what);
  }
}

function encodeShortvec(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new RangeError("compact-u16 out of range");
  const out = [];
  let rem = n;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) { out.push(elem); break; }
    out.push(elem | 0x80);
  }
  return new Uint8Array(out);
}

/**
 * Decode a serialized transaction (base64 string or bytes).
 * Returns { version, signatures, header, staticKeys, accountKeys, recentBlockhash,
 *           instructions:[{programIndex, programId, accounts:[{index,pubkey,isSigner,isWritable}], data}],
 *           lookups, unresolvedLookups, size }
 * @param {string|Uint8Array} input
 * @param {{ resolvedLookups?: Record<string,string[]> }} [opts]
 */
export function decodeTransaction(input, opts = {}) {
  let bytes;
  try {
    bytes = typeof input === "string" ? fromBase64(input) : input;
  } catch (e) {
    throw new TxDecodeError("invalid base64: " + e.message);
  }
  if (!(bytes instanceof Uint8Array)) throw new TxDecodeError("transaction must be base64 string or Uint8Array");
  if (bytes.length > PACKET_DATA_SIZE) throw new TxDecodeError("transaction exceeds " + PACKET_DATA_SIZE + "-byte packet limit (" + bytes.length + ")");
  const r = new Reader(bytes);
  const sigCount = r.shortvec("signature count");
  if (sigCount === 0) throw new TxDecodeError("transaction has no signature slots");
  const signatures = [];
  for (let i = 0; i < sigCount; i++) signatures.push(r.bytes(64, "signature"));
  const msgStart = r.o;
  let version = "legacy";
  const first = r.b[r.o];
  if (first === undefined) throw new TxDecodeError("missing message");
  if (first & 0x80) {
    const v = first & 0x7f;
    if (v !== 0) throw new TxDecodeError("unsupported message version " + v);
    version = 0;
    r.o++;
  }
  const header = {
    numRequiredSignatures: r.u8("header"),
    numReadonlySigned: r.u8("header"),
    numReadonlyUnsigned: r.u8("header"),
  };
  const nKeys = r.shortvec("account key count");
  if (nKeys === 0) throw new TxDecodeError("no account keys");
  const staticKeys = [];
  for (let i = 0; i < nKeys; i++) staticKeys.push(b58encode(r.bytes(32, "account key")));
  if (new Set(staticKeys).size !== staticKeys.length) throw new TxDecodeError("duplicate account keys");
  const { numRequiredSignatures: nReq, numReadonlySigned: nRoS, numReadonlyUnsigned: nRoU } = header;
  if (nReq === 0) throw new TxDecodeError("header requires zero signatures");
  if (nReq > nKeys) throw new TxDecodeError("header requires more signers than account keys");
  if (nRoS >= nReq) throw new TxDecodeError("fee payer must be a writable signer");
  if (nRoU > nKeys - nReq) throw new TxDecodeError("readonly-unsigned count exceeds unsigned keys");
  if (sigCount !== nReq) throw new TxDecodeError("signature count " + sigCount + " != required signers " + nReq);
  const recentBlockhash = b58encode(r.bytes(32, "recent blockhash"));
  const nIx = r.shortvec("instruction count");
  const rawIx = [];
  for (let i = 0; i < nIx; i++) {
    const programIndex = r.u8("program index");
    const nAcc = r.shortvec("instruction account count");
    const accIdx = Array.from(r.bytes(nAcc, "instruction accounts"));
    const dataLen = r.shortvec("instruction data length");
    const data = r.bytes(dataLen, "instruction data");
    rawIx.push({ programIndex, accIdx, data });
  }
  const lookups = [];
  if (version === 0) {
    const nL = r.shortvec("lookup table count");
    for (let i = 0; i < nL; i++) {
      const table = b58encode(r.bytes(32, "lookup table key"));
      const w = Array.from(r.bytes(r.shortvec("lookup writable count"), "lookup writable indexes"));
      const ro = Array.from(r.bytes(r.shortvec("lookup readonly count"), "lookup readonly indexes"));
      lookups.push({ table, writableIndexes: w, readonlyIndexes: ro });
    }
  }
  if (r.o !== bytes.length) throw new TxDecodeError("trailing bytes after message (" + (bytes.length - r.o) + ")");

  // Build the full account list: static, then lookup-writable, then lookup-readonly.
  const resolved = opts.resolvedLookups || {};
  const unresolvedLookups = [];
  const loadedW = [], loadedR = [];
  for (const l of lookups) {
    const table = resolved[l.table];
    if (!table) unresolvedLookups.push(l.table);
    const pick = (idx) => {
      if (!table) return "LOOKUP:" + l.table + "#" + idx;
      const a = table[idx];
      if (!isPubkey(a)) throw new TxDecodeError("lookup " + l.table + " index " + idx + " not resolvable");
      return a;
    };
    l.writableIndexes.forEach((i) => loadedW.push(pick(i)));
    l.readonlyIndexes.forEach((i) => loadedR.push(pick(i)));
  }
  const accountKeys = [...staticKeys, ...loadedW, ...loadedR];
  const isSigner = (i) => i < nReq;
  const isWritable = (i) => {
    if (i < nKeys) return i < nReq ? i < nReq - nRoS : i < nKeys - nRoU;
    return i < nKeys + loadedW.length;
  };
  const instructions = rawIx.map((ix, n) => {
    if (ix.programIndex >= accountKeys.length) throw new TxDecodeError("instruction " + n + " program index out of range");
    if (ix.programIndex === 0) throw new TxDecodeError("instruction " + n + " uses the fee payer as program");
    if (ix.programIndex >= staticKeys.length) throw new TxDecodeError("instruction " + n + " program id must be a static key, not loaded from a lookup table");
    const accounts = ix.accIdx.map((i) => {
      if (i >= accountKeys.length) throw new TxDecodeError("instruction " + n + " account index " + i + " out of range");
      return { index: i, pubkey: accountKeys[i], isSigner: isSigner(i), isWritable: isWritable(i) };
    });
    return { index: n, programIndex: ix.programIndex, programId: accountKeys[ix.programIndex], accounts, data: ix.data };
  });
  return {
    version, signatures, header, staticKeys, accountKeys, recentBlockhash, instructions, lookups,
    unresolvedLookups, size: bytes.length, messageBytes: bytes.subarray(msgStart),
    feePayer: staticKeys[0],
    signers: staticKeys.slice(0, nReq),
  };
}

/**
 * Build an unsigned transaction (zeroed signature slots) - used by the demo and tests to craft
 * benign and adversarial payloads. Account ordering follows Solana's message compilation rules.
 * @param {{payer:string, recentBlockhash:string, instructions:{programId:string, keys:{pubkey:string,isSigner:boolean,isWritable:boolean}[], data:Uint8Array}[], version?: "legacy"|0, lookups?: {table:string, writableIndexes:number[], readonlyIndexes:number[]}[], lookupRefs?: Record<string,{table:string, writable:boolean, index:number}>}} spec
 */
export function buildTransaction(spec) {
  const metas = new Map();
  const touch = (pubkey, isSigner, isWritable) => {
    if (!isPubkey(pubkey)) throw new Error("invalid pubkey " + pubkey);
    const m = metas.get(pubkey) || { pubkey, isSigner: false, isWritable: false };
    m.isSigner ||= isSigner; m.isWritable ||= isWritable;
    metas.set(pubkey, m);
  };
  touch(spec.payer, true, true);
  const refs = spec.lookupRefs || {};
  for (const ix of spec.instructions) {
    for (const k of ix.keys) if (!refs[k.pubkey]) touch(k.pubkey, k.isSigner, k.isWritable);
    touch(ix.programId, false, false);
  }
  const all = [...metas.values()];
  const payer = all.shift();
  const rank = (m) => (m.isSigner ? (m.isWritable ? 0 : 1) : (m.isWritable ? 2 : 3));
  all.sort((a, b) => rank(a) - rank(b));
  const ordered = [payer, ...all];
  const nReq = ordered.filter((m) => m.isSigner).length;
  const nRoS = ordered.filter((m) => m.isSigner && !m.isWritable).length;
  const nRoU = ordered.filter((m) => !m.isSigner && !m.isWritable).length;
  const keyIndex = new Map(ordered.map((m, i) => [m.pubkey, i]));
  // loaded addresses: writable lookups first, then readonly, in table order
  const lookups = spec.lookups || [];
  let next = ordered.length;
  const loadedIndex = new Map();
  for (const pass of ["w", "r"]) {
    for (const l of lookups) {
      const list = pass === "w" ? l.writableIndexes : l.readonlyIndexes;
      for (const idx of list) loadedIndex.set(l.table + "#" + idx, next++);
    }
  }
  const indexOf = (pubkey) => {
    if (refs[pubkey]) {
      const r = refs[pubkey];
      const i = loadedIndex.get(r.table + "#" + r.index);
      if (i === undefined) throw new Error("lookup ref not declared");
      return i;
    }
    return keyIndex.get(pubkey);
  };
  const parts = [];
  if (spec.version === 0) parts.push(new Uint8Array([0x80]));
  parts.push(new Uint8Array([nReq, nRoS, nRoU]));
  parts.push(encodeShortvec(ordered.length));
  for (const m of ordered) parts.push(b58decode(m.pubkey));
  const bh = b58decode(spec.recentBlockhash);
  if (bh.length !== 32) throw new Error("recentBlockhash must be 32 bytes");
  parts.push(bh);
  parts.push(encodeShortvec(spec.instructions.length));
  for (const ix of spec.instructions) {
    parts.push(new Uint8Array([indexOf(ix.programId)]));
    parts.push(encodeShortvec(ix.keys.length));
    parts.push(new Uint8Array(ix.keys.map((k) => indexOf(k.pubkey))));
    parts.push(encodeShortvec(ix.data.length));
    parts.push(ix.data);
  }
  if (spec.version === 0) {
    parts.push(encodeShortvec(lookups.length));
    for (const l of lookups) {
      parts.push(b58decode(l.table));
      parts.push(encodeShortvec(l.writableIndexes.length), new Uint8Array(l.writableIndexes));
      parts.push(encodeShortvec(l.readonlyIndexes.length), new Uint8Array(l.readonlyIndexes));
    }
  }
  const message = concatBytes(...parts);
  const tx = concatBytes(encodeShortvec(nReq), new Uint8Array(64 * nReq), message);
  return { bytes: tx, base64: toBase64(tx) };
}

export { encodeShortvec };
