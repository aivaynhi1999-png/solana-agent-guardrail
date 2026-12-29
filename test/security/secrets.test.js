// Repository hygiene: zero secrets, zero runtime deps, read-only by construction, browser-safe core.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { isBase58SecretKey } from "../../src/base58.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SKIP = new Set(["node_modules", ".git", "dist"]);
function walk(dir, out = []) {
  for (const n of readdirSync(dir)) {
    if (SKIP.has(n)) continue;
    const p = join(dir, n);
    const st = statSync(p);
    if (st.isDirectory()) walk(p, out);
    else if (st.size < 2000000 && !/\.(png|jpg|gif|ico|pdf|zip|tgz)$/i.test(n)) out.push(p);
  }
  return out;
}
const files = walk(root);

test("no private keys, seed phrases or secret-looking material in the repository", () => {
  const hits = [];
  const mnemonic = /^\s*(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\s*$/;
  for (const f of files) {
    const text = readFileSync(f, "utf8");
    const rel = relative(root, f);
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) hits.push(rel + ": PEM private key");
    // Public tx signatures are also 64 bytes of base58; in JSON evidence they are allowed only under a "signature(s)" key.
    const sigOk = new Set();
    if (f.endsWith(".json")) {
      const walkJ = (v, k) => { if (Array.isArray(v)) v.forEach((x) => walkJ(x, k)); else if (v && typeof v === "object") for (const [kk, x] of Object.entries(v)) walkJ(x, kk); else if (typeof v === "string" && /signature/i.test(k || "")) sigOk.add(v); };
      try { walkJ(JSON.parse(text), ""); } catch { /* not JSON */ }
    }
    for (const tok of text.match(/[1-9A-HJ-NP-Za-km-z]{80,90}/g) || []) if (isBase58SecretKey(tok) && !sigOk.has(tok)) hits.push(rel + ": base58 64-byte key");
    if (/\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/.test(text)) hits.push(rel + ": 64-byte JSON array");
    if (/(^|[^0-9a-fA-F])[0-9a-fA-F]{128}([^0-9a-fA-F]|$)/.test(text)) hits.push(rel + ": 128-hex");
    for (const line of text.split("\n")) if (mnemonic.test(line) && !/[.,:;]/.test(line)) hits.push(rel + ": mnemonic-shaped line");
    if (/(api[_-]?key|apikey|secret|password|passwd|auth[_-]?token|access[_-]?token|bearer)\s*[:=]\s*["'][A-Za-z0-9_\-]{24,}["']/i.test(text)) hits.push(rel + ": hard-coded credential");
  }
  assert.deepEqual(hits, []);
  assert.ok(files.length > 20, "scanned " + files.length + " files");
});

test("zero runtime dependencies", () => {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined);
});

test("core is browser-safe and read-only by construction", () => {
  // The decision core stays browser-safe and keyless. src/isolated-signer.js is the separate Node signer
  // boundary (Milestone 1): it alone may import node:crypto, and it is checked separately below.
  const SIGNER = "isolated-signer.js";
  const src = readdirSync(join(root, "src")).filter((f) => f.endsWith(".js") && f !== SIGNER);
  for (const f of src) {
    const t = readFileSync(join(root, "src", f), "utf8");
    for (const m of t.matchAll(/^import .* from "([^"]+)";/gm)) assert.ok(m[1].startsWith("./"), f + " imports " + m[1]);
    assert.ok(!/require\(|process\.|Keypair|nacl|\.sign\(|signTransaction|secretKey\b/.test(t), f + " must not touch keys or node globals");
    if (f !== "rpc.js") assert.ok(!/fetch\(/.test(t), f + " must not do network I/O");
  }
  const signer = readFileSync(join(root, "src", SIGNER), "utf8");
  for (const m of signer.matchAll(/^import .* from "([^"]+)";/gm)) assert.ok(m[1].startsWith("./") || m[1] === "node:crypto", SIGNER + " imports " + m[1]);
  assert.ok(!/fetch\(|sendTransaction|sendRawTransaction|process\.env|writeFileSync/.test(signer), SIGNER + " must never send transactions or read env secrets");
  assert.ok(!/^export .*(privateKey|secretKey)/m.test(signer), SIGNER + " must not export private key material");
  const idx = readFileSync(join(root, "src/index.js"), "utf8");
  assert.ok(!idx.includes("isolated-signer"), "browser bundle entry must not pull in the Node signer");
  const rpc = readFileSync(join(root, "src/rpc.js"), "utf8");
  const allow = rpc.slice(rpc.indexOf("READ_ONLY_METHODS"), rpc.indexOf("]);", rpc.indexOf("READ_ONLY_METHODS")));
  for (const w of ["sendTransaction", "requestAirdrop", "sendRawTransaction"]) assert.ok(!allow.includes('"' + w + '"'), w + " must not be allowlisted");
});

test(".gitignore keeps local artifacts out", () => {
  const gi = readFileSync(join(root, ".gitignore"), "utf8");
  for (const p of ["node_modules", "audit.jsonl", ".env"]) assert.ok(gi.includes(p), p);
});
