// Dependency-free Base58 (Bitcoin alphabet, as used by Solana) and pubkey validation.
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MAP = new Map([...ALPHABET].map((c, i) => [c, i]));

export function b58encode(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) { s = ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  return "1".repeat(zeros) + s;
}

export function b58decode(str) {
  if (typeof str !== "string" || str.length === 0) throw new Error("base58 input must be a non-empty string");
  if (str.length > 128) throw new Error("base58 input too long");
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  let n = 0n;
  for (const ch of str) {
    const v = MAP.get(ch);
    if (v === undefined) throw new Error("invalid base58 character: " + JSON.stringify(ch));
    n = n * 58n + BigInt(v);
  }
  const body = [];
  while (n > 0n) { body.unshift(Number(n & 0xffn)); n >>= 8n; }
  return new Uint8Array([...new Array(zeros).fill(0), ...body]);
}

/** True when s is a canonical base58 string that decodes to exactly 32 bytes. */
export function isPubkey(s) {
  if (typeof s !== "string" || s.length < 32 || s.length > 44) return false;
  try {
    const b = b58decode(s);
    return b.length === 32 && b58encode(b) === s;
  } catch {
    return false;
  }
}

/** True when s looks like a base58 64-byte ed25519 secret key (keypair export). */
export function isBase58SecretKey(s) {
  if (typeof s !== "string" || s.length < 80 || s.length > 90) return false;
  try { return b58decode(s).length === 64; } catch { return false; }
}
