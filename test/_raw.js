// Raw (unvalidated) transaction serializer for crafting malformed payloads in tests.
import { encodeShortvec } from "../src/tx.js";
import { b58decode } from "../src/base58.js";
import { concatBytes } from "../src/bytes.js";

export function rawTx({ sigCount, header, keys, blockhash, ixs, version, lookups = [] }) {
  const parts = [encodeShortvec(sigCount ?? header[0]), new Uint8Array(64 * (sigCount ?? header[0]))];
  if (version !== undefined) parts.push(new Uint8Array([0x80 | version]));
  parts.push(new Uint8Array(header), encodeShortvec(keys.length), ...keys.map((k) => b58decode(k)), b58decode(blockhash), encodeShortvec(ixs.length));
  for (const i of ixs) parts.push(new Uint8Array([i.p]), encodeShortvec(i.a.length), new Uint8Array(i.a), encodeShortvec(i.d.length), new Uint8Array(i.d));
  if (version !== undefined) {
    parts.push(encodeShortvec(lookups.length));
    for (const l of lookups) parts.push(b58decode(l.table), encodeShortvec(l.w.length), new Uint8Array(l.w), encodeShortvec(l.r.length), new Uint8Array(l.r));
  }
  return concatBytes(...parts);
}
