// Tamper-evident, deterministic audit log: canonical JSON records chained with SHA-256.
import { canonicalJson, sha256Hex } from "./bytes.js";

export const GENESIS = "0".repeat(64);

export class AuditLog {
  /** @param {{ sink?: (line:string)=>void, prev?: string, seq?: number }} [opts] */
  constructor(opts = {}) {
    this.sink = opts.sink || null;
    this.prev = opts.prev || GENESIS;
    this.seq = opts.seq || 0;
    this.records = [];
  }
  append(entry) {
    const rec = { ...entry, seq: ++this.seq, prev: this.prev };
    const hash = sha256Hex(canonicalJson(rec));
    const full = { ...rec, hash };
    const line = canonicalJson(full);
    this.prev = hash;
    this.records.push(line);
    if (this.sink) this.sink(line);
    return { seq: full.seq, hash };
  }
  lines() { return [...this.records]; }
}

/** Verify a chain given JSONL text or an array of lines. */
export function verifyAudit(input) {
  const lines = (Array.isArray(input) ? input : String(input).split("\n")).filter((l) => l.trim() !== "");
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let rec;
    try { rec = JSON.parse(lines[i]); } catch { return { ok: false, records: lines.length, firstBadLine: i + 1, error: "invalid JSON" }; }
    const { hash, ...body } = rec;
    if (body.prev !== prev) return { ok: false, records: lines.length, firstBadLine: i + 1, error: "broken prev link" };
    if (body.seq !== i + 1) return { ok: false, records: lines.length, firstBadLine: i + 1, error: "sequence gap" };
    if (sha256Hex(canonicalJson(body)) !== hash) return { ok: false, records: lines.length, firstBadLine: i + 1, error: "hash mismatch (record modified)" };
    prev = hash;
  }
  return { ok: true, records: lines.length, firstBadLine: null, head: prev };
}
