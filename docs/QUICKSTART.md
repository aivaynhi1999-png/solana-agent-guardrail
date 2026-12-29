# 5-minute quickstart: put an isolated signer in front of your Solana AI agent

Goal: by the end of this page your agent can ask for a signature, but **only the isolated signer holds the private key**, and it signs **only the exact transaction bytes it inspected itself** when the verdict is `ALLOW`.

Requirements: Node.js >= 18. No runtime dependencies, no install step beyond cloning.

## 1. Get the code (30 seconds)

```bash
git clone <repo-url> solana-agent-guardrail
cd solana-agent-guardrail
node examples/isolated-signer-demo.js
```

Expected output (keys and signatures differ on every run because the demo generates a fresh Ed25519 keypair):

```text
legit_payment: ALLOW SIGNED digest <sha256 of the message bytes>
  verify: {"ok":true,"code":"VERIFIED",...}
drain_wallet: DENY NOT SIGNED SIGNER_REFUSED_DENY,DESTINATION_NOT_ALLOWED,...
swap_after_check: DENY NOT SIGNED ...
tampered_signed_tx verify: {"ok":false,"code":"DIGEST_MISMATCH",...}
audit records: 7 chain ok: true | signed: 1 refused: 2
```

## 2. Write your policy (1 minute)

Create `my-policy.json`. `agent_wallet` **must be the public key of the signer** (the signer refuses to start otherwise).

```json
{
  "name": "my-agent-policy",
  "agent_wallet": "<SIGNER_PUBLIC_KEY_BASE58>",
  "max_per_tx_lamports": "50000000",
  "daily_budget_lamports": "100000000",
  "min_reserve_lamports": "10000000",
  "max_priority_fee_lamports": "100000",
  "allowed_destinations": ["<VENDOR_WALLET>"],
  "allowed_token_accounts": ["<VENDOR_TOKEN_ACCOUNT>"],
  "allowed_programs": [
    "11111111111111111111111111111111",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
  ],
  "token_limits": {
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": { "symbol": "USDC", "max_per_tx": "25000000", "daily_budget": "100000000" }
  }
}
```

Amounts are lamports / token base units, as strings. Anything not allowlisted is denied.

## 3. Wire the isolated signer into your agent (1.5 minutes)

Run the signer in a separate process (or at least a separate module boundary) from the agent. Give the agent only `agentHandle(signer)`.

```js
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { IsolatedSigner, agentHandle } from "./src/isolated-signer.js";

// In production load the keypair from your keystore/HSM inside the signer process.
// The demo generates one; the private key never leaves the IsolatedSigner instance.
const keyPair = generateKeyPairSync("ed25519");
const policy = JSON.parse(readFileSync("my-policy.json", "utf8"));
// policy.agent_wallet must equal the signer's public key:
const signer = new IsolatedSigner({ keyPair, policy: { ...policy, agent_wallet: publicKeyOf(keyPair) } });
const agent = agentHandle(signer);   // { publicKey, signTransaction, verifySigned } - no key material

// ---- agent side ----
const result = agent.signTransaction(serializedTxBytesOrBase64, { balanceLamports: 1_000_000_000n });
if (!result.signed) {
  console.log("refused:", result.verdict, result.reasons.map((r) => r.code));
} else {
  // result.signedTransactionBase64 can be broadcast by your own sender; the signer never sends.
  console.log(result.signature, result.txDigestSha256);
}
```

`publicKeyOf`:

```js
import { b58encode } from "./src/base58.js";
function publicKeyOf(keyPair) {
  const der = keyPair.publicKey.export({ type: "spki", format: "der" });
  return b58encode(new Uint8Array(der.subarray(der.length - 32)));
}
```

What the signer does on every call:

1. Copies the serialized bytes immediately (later edits to your buffer are ignored).
2. Runs `guard.evaluateTransaction(rawTxBytes, ctx)` on that copy.
3. Computes `txDigestSha256` = SHA-256 of the exact message bytes (the bytes Ed25519 signs on Solana).
4. Signs those exact message bytes **only if** `verdict === "ALLOW"`. `REVIEW` and `DENY` are never signed.
5. Returns `signature`, `txDigestSha256`, the signed transaction and a hash-chained audit record.

## 4. First guarded payment and first attack (1 minute)

```js
// Optional: bind the request to a digest you inspected earlier.
const r = agent.signTransaction(txBytes, {
  balanceLamports: 1_000_000_000n,
  expectedDigestSha256: digestYouSawEarlier,   // mismatch => refused with DIGEST_MISMATCH
});
```

- A payment to an allowlisted destination within caps returns `signed: true`.
- A drain, unlimited `Approve`, `SetAuthority`, hidden instruction, priority-fee burn, rogue recipient or truncated bytes returns `signed: false` and `signature: null`.

Check a signed transaction later (for example before broadcasting):

```js
agent.verifySigned(result.signedTransaction, result.txDigestSha256);
// { ok: true, code: "VERIFIED" } or { ok: false, code: "DIGEST_MISMATCH" | "SIGNATURE_INVALID" | ... }
```

## 5. Inspect the SHA-256 audit log (30 seconds)

```js
import { verifyAudit } from "./src/audit.js";
for (const line of signer.audit.lines()) console.log(line);
console.log(verifyAudit(signer.audit.lines()));   // { ok: true, records: N, ... }
```

Each signer record contains `verdict`, `signed`, `message_sha256` (same value as `txDigestSha256`), `tx_sha256`, the base58 `signature` when signed, and the hash link to the previous record. Editing any record breaks `verifyAudit`.

## 6. Measure false positives yourself (30 seconds)

```bash
node scripts/benchmark-false-positives.js            # includes a read-only devnet sample
node scripts/benchmark-false-positives.js --offline  # local corpus only
node --test test/unit/isolated-signer.test.js
```

Results are written to `evidence/false_positive_benchmark.json`.

## Limits (please read)

- The signer is isolated **in process memory** via a module boundary and a `WeakMap`. It is a reference implementation of the boundary, not an HSM. For real funds, run it in a separate process or remote signer and keep the same check-then-sign logic inside that boundary.
- The signer never broadcasts. Sending is your responsibility.
- Static decoding cannot see inner CPIs of opaque programs; pass a read-only simulation result in `ctx.simulation` for those.
- Supported wire formats: legacy and v0. Message version 1 is rejected (fail-closed).
