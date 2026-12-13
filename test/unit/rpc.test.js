import { test } from "node:test";
import assert from "node:assert/strict";
import { ReadOnlyRpc, RpcError, READ_ONLY_METHODS } from "../../src/rpc.js";
import { b58decode } from "../../src/base58.js";
import { K } from "../../src/scenarios.js";

function mockFetch(responses) {
  const calls = [];
  const f = async (url, init) => {
    calls.push(JSON.parse(init.body));
    const r = responses.shift();
    if (r instanceof Error) throw r;
    return { status: r.status ?? 200, json: async () => r.body };
  };
  f.calls = calls;
  return f;
}

test("write methods are refused before any network I/O", async () => {
  const f = mockFetch([]);
  const rpc = new ReadOnlyRpc("devnet", { fetch: f });
  for (const m of ["sendTransaction", "requestAirdrop", "sendRawTransaction", "setLogFilter", "minimumLedgerSlot_write"]) await assert.rejects(rpc.call(m, []), RpcError);
  await assert.rejects(rpc.call("simulateTransaction", ["AA==", { sigVerify: true }]), RpcError);
  assert.equal(f.calls.length, 0);
  assert.ok(!READ_ONLY_METHODS.has("sendTransaction") && !READ_ONLY_METHODS.has("requestAirdrop"));
  assert.throws(() => new ReadOnlyRpc("ftp://x"), RpcError);
});

test("retries transient HTTP errors, never retries JSON-RPC errors", async () => {
  const f = mockFetch([{ status: 503, body: {} }, { status: 429, body: {} }, { body: { result: 123 } }]);
  const rpc = new ReadOnlyRpc("devnet", { fetch: f, retries: 2 });
  rpc.retries = 2;
  assert.equal(await rpc.call("getSlot"), 123);
  assert.equal(f.calls.length, 3);
  const f2 = mockFetch([{ body: { error: { code: -32602, message: "Invalid param" } } }, { body: { result: 1 } }]);
  await assert.rejects(new ReadOnlyRpc("devnet", { fetch: f2 }).call("getBalance", [K.agent]), /Invalid param/);
  assert.equal(f2.calls.length, 1);
});

test("simulate() maps simulateTransaction into the guardrail simulation shape", async () => {
  const f = mockFetch([{ body: { result: { value: 1000000000 } } }, { body: { result: { context: { slot: 7 }, value: { err: null, logs: ["ok"], unitsConsumed: 150, accounts: [{ lamports: 979995000 }] } } } }]);
  const sim = await new ReadOnlyRpc("devnet", { fetch: f }).simulate("AQ==", K.agent);
  assert.deepEqual([sim.preLamports, sim.postLamports, sim.err, sim.slot], [1000000000n, 979995000n, null, 7]);
  const cfg = f.calls[1].params[1];
  assert.equal(cfg.sigVerify, false);
  assert.equal(cfg.replaceRecentBlockhash, true);
  assert.deepEqual(cfg.accounts.addresses, [K.agent]);
});

test("resolveLookupTables parses the on-chain ALT layout", async () => {
  const data = new Uint8Array(56 + 64);
  data.set(b58decode(K.vendor), 56);
  data.set(b58decode(K.payroll), 88);
  const f = mockFetch([{ body: { result: { value: { data: [Buffer.from(data).toString("base64"), "base64"] } } } }]);
  const out = await new ReadOnlyRpc("devnet", { fetch: f }).resolveLookupTables([K.lookupTable]);
  assert.deepEqual(out[K.lookupTable], [K.vendor, K.payroll]);
  const f2 = mockFetch([{ body: { result: { value: { data: [Buffer.from(new Uint8Array(57)).toString("base64"), "base64"] } } } }]);
  await assert.rejects(new ReadOnlyRpc("devnet", { fetch: f2 }).resolveLookupTables([K.lookupTable]), RpcError);
});
