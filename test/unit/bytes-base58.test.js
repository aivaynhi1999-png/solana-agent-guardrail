import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { sha256Hex, fromBase64, toBase64, canonicalJson, readU64LE, writeU64LE, U64_MAX } from "../../src/bytes.js";
import { b58encode, b58decode, isPubkey, isBase58SecretKey } from "../../src/base58.js";
import { PROGRAMS } from "../../src/programs.js";

test("sha256 matches node:crypto on 300 random inputs incl. block boundaries", () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1000]) {
    const b = randomBytes(len);
    assert.equal(sha256Hex(new Uint8Array(b)), createHash("sha256").update(b).digest("hex"));
  }
  for (let i = 0; i < 289; i++) {
    const b = randomBytes(Math.floor(Math.random() * 300));
    assert.equal(sha256Hex(new Uint8Array(b)), createHash("sha256").update(b).digest("hex"));
  }
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("base64 strict decode matches Buffer and rejects garbage", () => {
  for (let i = 0; i < 200; i++) {
    const b = randomBytes(Math.floor(Math.random() * 200) + 1);
    const s = b.toString("base64");
    assert.deepEqual(Buffer.from(fromBase64(s)), b);
    assert.equal(toBase64(new Uint8Array(b)), s);
  }
  for (const bad of ["", "   ", "abc$", "a", "%%%%", "ab=c", "====="]) assert.throws(() => fromBase64(bad));
  assert.throws(() => fromBase64(null));
});

test("base58 round-trips and validates canonical 32-byte pubkeys", () => {
  for (let i = 0; i < 200; i++) {
    const b = new Uint8Array(randomBytes(32));
    if (i % 10 === 0) b[0] = 0;
    assert.deepEqual(b58decode(b58encode(b)), b);
    assert.ok(isPubkey(b58encode(b)));
  }
  for (const p of Object.values(PROGRAMS)) assert.ok(isPubkey(p), p);
  for (const bad of ["", "0OIl", "abc", "1".repeat(45), "11111111111111111111111111111111x", 42, null, "So1111111111111111111111111111111111111111O"]) assert.equal(isPubkey(bad), false);
  assert.throws(() => b58decode("0"));
  assert.ok(isBase58SecretKey(b58encode(new Uint8Array(randomBytes(64)))));
  assert.equal(isBase58SecretKey(PROGRAMS.TOKEN), false);
});

test("u64 helpers: round-trip, bounds, overflow", () => {
  for (const v of [0n, 1n, 255n, 2n ** 32n, U64_MAX]) assert.equal(readU64LE(writeU64LE(v), 0), v);
  assert.throws(() => writeU64LE(-1n));
  assert.throws(() => writeU64LE(U64_MAX + 1n));
  assert.throws(() => readU64LE(new Uint8Array(7), 0));
});

test("canonicalJson is key-order independent and BigInt-safe", () => {
  assert.equal(canonicalJson({ b: 1, a: [2n, { d: null, c: "x" }] }), canonicalJson({ a: [2n, { c: "x", d: null }], b: 1 }));
  assert.equal(canonicalJson({ x: NaN, y: undefined, z: Infinity }), '{"x":null,"z":null}');
});
