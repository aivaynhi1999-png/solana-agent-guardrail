import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { decodeTransaction, buildTransaction, TxDecodeError, encodeShortvec } from "../../src/tx.js";
import { Guardrail } from "../../src/engine.js";
import { ix, demoKey } from "../../src/ix.js";
import { PROGRAMS } from "../../src/programs.js";
import { fromBase64, toBase64, concatBytes } from "../../src/bytes.js";
import { DEMO_POLICY, K } from "../../src/scenarios.js";
import { rawTx } from "../_raw.js";

const A = K.agent, V = K.vendor;
const legit = () => buildTransaction({ payer: A, recentBlockhash: K.blockhash, instructions: [ix.computeUnitPrice(1000n), ix.systemTransfer(A, V, 5n)] });

test("decodes legacy tx: header, keys, signer/writable flags, instructions", () => {
  const d = decodeTransaction(legit().base64);
  assert.equal(d.version, "legacy");
  assert.equal(d.feePayer, A);
  assert.deepEqual(d.signers, [A]);
  assert.equal(d.instructions.length, 2);
  const t = d.instructions[1];
  assert.equal(t.programId, PROGRAMS.SYSTEM);
  assert.deepEqual(t.accounts.map((a) => [a.pubkey, a.isSigner, a.isWritable]), [[A, true, true], [V, false, true]]);
  assert.equal(d.instructions[0].programId, PROGRAMS.COMPUTE_BUDGET);
});

test("decodes v0 tx with lookup tables, resolved and unresolved", () => {
  const table = demoKey("t1");
  const spec = { payer: A, recentBlockhash: K.blockhash, version: 0, lookups: [{ table, writableIndexes: [2], readonlyIndexes: [] }], lookupRefs: { [V]: { table, writable: true, index: 2 } }, instructions: [ix.systemTransfer(A, V, 7n)] };
  const b = buildTransaction(spec).base64;
  const un = decodeTransaction(b);
  assert.equal(un.version, 0);
  assert.deepEqual(un.unresolvedLookups, [table]);
  assert.match(un.instructions[0].accounts[1].pubkey, /^LOOKUP:/);
  const res = decodeTransaction(b, { resolvedLookups: { [table]: [demoKey("x"), demoKey("y"), V] } });
  assert.equal(res.instructions[0].accounts[1].pubkey, V);
  assert.equal(res.instructions[0].accounts[1].isWritable, true);
  assert.throws(() => decodeTransaction(b, { resolvedLookups: { [table]: [demoKey("x")] } }), TxDecodeError);
});

test("every truncation of a valid tx is rejected with TxDecodeError (fail-closed)", () => {
  const bytes = legit().bytes;
  for (let n = 0; n < bytes.length; n++) assert.throws(() => decodeTransaction(bytes.subarray(0, n)), TxDecodeError, "prefix " + n);
});

test("structural attacks are rejected", () => {
  const good = legit().bytes;
  const SYS = PROGRAMS.SYSTEM, BH = K.blockhash;
  const xfer = [2, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0];
  const ok = { header: [1, 0, 1], keys: [A, V, SYS], blockhash: BH, ixs: [{ p: 2, a: [0, 1], d: xfer }] };
  assert.doesNotThrow(() => decodeTransaction(rawTx(ok)), "raw baseline must decode");
  const cases = {
    trailing: concatBytes(good, new Uint8Array([0])),
    oversize: new Uint8Array(1233),
    zeroSigs: rawTx({ ...ok, sigCount: 0 }),
    sigMismatch: rawTx({ ...ok, sigCount: 2 }),
    nonCanonicalShortvec: concatBytes(new Uint8Array([0x81, 0x00]), good.subarray(1)),
    version1: rawTx({ ...ok, version: 1 }),
    headerTooManySigners: rawTx({ ...ok, header: [4, 0, 0], sigCount: 4 }),
    feePayerReadonly: rawTx({ ...ok, header: [1, 1, 1] }),
    zeroRequiredSigs: rawTx({ ...ok, header: [0, 0, 1], sigCount: 1 }),
    readonlyUnsignedOverflow: rawTx({ ...ok, header: [1, 0, 3] }),
    programIsFeePayer: rawTx({ ...ok, ixs: [{ p: 0, a: [0, 1], d: xfer }] }),
    programIndexOOB: rawTx({ ...ok, ixs: [{ p: 9, a: [0, 1], d: xfer }] }),
    accountIndexOOB: rawTx({ ...ok, ixs: [{ p: 2, a: [0, 7], d: xfer }] }),
    duplicateKeys: rawTx({ ...ok, keys: [A, A, SYS] }),
    noKeys: rawTx({ ...ok, keys: [], ixs: [] }),
    programFromLookup: rawTx({ ...ok, version: 0, ixs: [{ p: 3, a: [0, 1], d: xfer }], lookups: [{ table: demoKey("t2"), w: [], r: [0] }] }),
  };
  for (const [name, b] of Object.entries(cases)) assert.throws(() => decodeTransaction(b), TxDecodeError, name);
  assert.throws(() => decodeTransaction("not base64 !!"), TxDecodeError);
  assert.throws(() => decodeTransaction(12345), TxDecodeError);
});

test("compact-u16 encoding matches spec vectors", () => {
  const vec = { 0: [0], 127: [0x7f], 128: [0x80, 0x01], 255: [0xff, 0x01], 16383: [0xff, 0x7f], 16384: [0x80, 0x80, 0x01], 65535: [0xff, 0xff, 0x03] };
  for (const [n, bytes] of Object.entries(vec)) assert.deepEqual([...encodeShortvec(Number(n))], bytes);
  assert.throws(() => encodeShortvec(65536));
});

test("fuzz: 3000 random buffers and 3000 bit-flipped txs never crash the engine", () => {
  const g = new Guardrail(DEMO_POLICY, { now: () => 0 });
  const good = legit().bytes;
  const verdicts = new Set();
  for (let i = 0; i < 3000; i++) {
    const r = new Uint8Array(randomBytes(Math.floor(Math.random() * 400)));
    const d = g.evaluateTransaction(toBase64(r).length ? toBase64(r) : "A", { commit: false, balanceLamports: 1000000000n });
    assert.ok(["ALLOW", "DENY", "REVIEW"].includes(d.verdict));
    verdicts.add(d.verdict);
  }
  for (let i = 0; i < 3000; i++) {
    const m = new Uint8Array(good);
    const pos = 65 + Math.floor(Math.random() * (m.length - 65));
    m[pos] ^= 1 << Math.floor(Math.random() * 8);
    const d = g.evaluateTransaction(m, { commit: false, balanceLamports: 1000000000n });
    assert.ok(["ALLOW", "DENY", "REVIEW"].includes(d.verdict));
    if (d.verdict === "ALLOW") {
      // an ALLOW after mutation must still be a transfer to an allowlisted address within caps
      const dec = decodeTransaction(m);
      for (const ins of dec.instructions) assert.ok([PROGRAMS.SYSTEM, PROGRAMS.COMPUTE_BUDGET].includes(ins.programId));
    }
  }
  assert.ok(verdicts.has("DENY"));
});
